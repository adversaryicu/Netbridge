#!/usr/bin/python3 -I
"""Unprivileged native Cardputer screen; networking belongs to a leased session."""
import getpass
import json
import os
from pathlib import Path
import select
import signal
import struct
import subprocess
import time

ROOT = Path('/usr/lib/netbridge')
KEY_LETTERS = {
    16: 'Q', 17: 'W', 18: 'E', 19: 'R', 20: 'T', 21: 'Y', 22: 'U', 23: 'I', 24: 'O', 25: 'P',
    30: 'A', 31: 'S', 32: 'D', 33: 'F', 34: 'G', 35: 'H', 36: 'J', 37: 'K', 38: 'L',
    44: 'Z', 45: 'X', 46: 'C', 47: 'V', 48: 'B', 49: 'N', 50: 'M',
}
KEYMAP_LOWER = {
    2: '1', 3: '2', 4: '3', 5: '4', 6: '5', 7: '6', 8: '7', 9: '8', 10: '9', 11: '0', 12: '-', 13: '=',
    16: 'q', 17: 'w', 18: 'e', 19: 'r', 20: 't', 21: 'y', 22: 'u', 23: 'i', 24: 'o', 25: 'p', 26: '[', 27: ']',
    30: 'a', 31: 's', 32: 'd', 33: 'f', 34: 'g', 35: 'h', 36: 'j', 37: 'k', 38: 'l', 39: ';', 40: "'", 41: '`',
    43: '\\', 44: 'z', 45: 'x', 46: 'c', 47: 'v', 48: 'b', 49: 'n', 50: 'm', 51: ',', 52: '.', 53: '/',
    57: ' ',
}
KEYMAP_SHIFT = {
    2: '!', 3: '@', 4: '#', 5: '$', 6: '%', 7: '^', 8: '&', 9: '*', 10: '(', 11: ')', 12: '_', 13: '+',
    16: 'Q', 17: 'W', 18: 'E', 19: 'R', 20: 'T', 21: 'Y', 22: 'U', 23: 'I', 24: 'O', 25: 'P', 26: '{', 27: '}',
    30: 'A', 31: 'S', 32: 'D', 33: 'F', 34: 'G', 35: 'H', 36: 'J', 37: 'K', 38: 'L', 39: ':', 40: '"', 41: '~',
    43: '|', 44: 'Z', 45: 'X', 46: 'C', 47: 'V', 48: 'B', 49: 'N', 50: 'M', 51: '<', 52: '>', 53: '?',
    57: ' ',
}
SHIFT_CODES = (42, 54)
CAPS_LOCK_CODE = 58
running = True


def decode_key_event(code, value, shift_keys, caps_lock):
    """Update modifier state and decode a Linux evdev key event into an action or character."""
    if code in SHIFT_CODES:
        if value in (1, 2):
            shift_keys.add(code)
        elif value == 0:
            shift_keys.discard(code)
        return None, shift_keys, caps_lock
    if code == CAPS_LOCK_CODE and value == 1:
        return None, shift_keys, not caps_lock
    if value not in (1, 2):
        return None, shift_keys, caps_lock
    if code == 1:
        return 'esc', shift_keys, caps_lock
    if code == 14:
        return 'backspace', shift_keys, caps_lock
    if code == 15:
        return 'tab', shift_keys, caps_lock
    if code == 28:
        return 'enter', shift_keys, caps_lock
    shifted = bool(shift_keys)
    if code in KEY_LETTERS:
        use_upper = shifted ^ caps_lock
        return (KEYMAP_SHIFT[code] if use_upper else KEYMAP_LOWER[code]), shift_keys, caps_lock
    table = KEYMAP_SHIFT if shifted else KEYMAP_LOWER
    return table.get(code), shift_keys, caps_lock


def authenticate_sudo(key_fd, draw_fn):
    """Ensure sudo credentials are cached, prompting on-screen if needed."""
    cached = subprocess.run(
        ['sudo', '-n', '-v'],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=10,
    )
    if cached.returncode == 0:
        return True

    user = getpass.getuser()
    password = ''
    show_password = False
    error = ''
    shift_keys = set()
    caps_lock = False

    def render_prompt(verifying=False):
        draw_fn({
            'prompt': 'sudo',
            'user': user,
            'value': password,
            'show_password': show_password,
            'shift': bool(shift_keys) or caps_lock,
            'verifying': verifying,
            'error': error,
        })

    render_prompt()
    while running:
        if not select.select([key_fd], [], [], 0.25)[0]:
            continue
        events = os.read(key_fd, 24 * 32)
        dirty = False
        for offset in range(0, len(events), 24):
            _, _, kind, code, value = struct.unpack('llHHi', events[offset:offset + 24])
            if kind != 1:
                continue
            prev_shift = bool(shift_keys) or caps_lock
            action, shift_keys, caps_lock = decode_key_event(code, value, shift_keys, caps_lock)
            if (bool(shift_keys) or caps_lock) != prev_shift:
                dirty = True
            if action == 'esc':
                return False
            if action == 'tab':
                show_password = not show_password
                dirty = True
            elif action == 'backspace':
                if password:
                    password = password[:-1]
                error = ''
                dirty = True
            elif action == 'enter':
                if not password:
                    error = 'Enter your password'
                    dirty = True
                    continue
                render_prompt(verifying=True)
                res = subprocess.run(
                    ['sudo', '-S', '-p', '', '-v'],
                    input=(password + '\n').encode('utf-8'),
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=15,
                )
                password = ''
                if res.returncode == 0:
                    return True
                error = 'Incorrect password. Try again.'
                dirty = True
            elif isinstance(action, str) and len(password) < 128:
                password += action
                error = ''
                dirty = True
        if dirty and running:
            render_prompt()
    return False


def stop(*_):
    global running
    running = False


def draw(data):
    # Render in a worker so Pillow/font allocations do not remain resident.
    pixels = subprocess.check_output(['/usr/bin/python3', '-I', str(ROOT / 'netbridge-screen.py')],
                                     input=json.dumps(data).encode(), timeout=10)
    if len(pixels) != 320 * 170 * 2:
        raise RuntimeError('Unexpected screen size')
    with open('/dev/fb0', 'r+b', buffering=0) as fb:
        fb.write(pixels)


def main():
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(sig, stop)
    if (Path('/sys/class/graphics/fb0/bits_per_pixel').read_text().strip() != '16'
            or Path('/sys/class/graphics/fb0/virtual_size').read_text().strip() != '320,170'):
        raise RuntimeError('This build requires the Cardputer 320x170 RGB565 framebuffer')
    key = os.open('/dev/input/by-path/platform-3f804000.i2c-event', os.O_RDONLY | os.O_NONBLOCK)
    proc = None
    try:
        if not authenticate_sudo(key, draw):
            return
        draw({'message': 'Starting Network Tap...', 'detail': 'Bringing up AP and portal'})
        proc = subprocess.Popen(['sudo', '-n', str(ROOT / 'netbridge-session.py')],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        buffer = b''
        ready = False
        prompt_mode = None
        country_code = ''
        session_data = None
        show_password = False
        deadline = time.monotonic() + 120
        heartbeat = 0
        while running and proc.poll() is None:
            readable, _, _ = select.select([key, proc.stdout], [], [], 0.25)
            if key in readable:
                events = os.read(key, 24 * 32)
                for offset in range(0, len(events), 24):
                    _, _, kind, code, value = struct.unpack('llHHi', events[offset:offset + 24])
                    if kind == 1 and value == 1:
                        if code == 1:
                            stop()
                        elif prompt_mode == 'country':
                            if code in KEY_LETTERS and len(country_code) < 2:
                                country_code += KEY_LETTERS[code]
                                draw({'prompt': 'country', 'code': country_code})
                            elif code == 14 and country_code:
                                country_code = country_code[:-1]
                                draw({'prompt': 'country', 'code': country_code})
                            elif code == 28:
                                if len(country_code) == 2 and country_code != '00':
                                    proc.stdin.write((json.dumps({'country': country_code}) + '\n').encode())
                                    proc.stdin.flush()
                                    prompt_mode = None
                                    deadline = time.monotonic() + 120
                                    draw({'message': f'Setting country {country_code}...', 'detail': 'Starting Network Tap'})
                                else:
                                    draw({'prompt': 'country', 'code': country_code, 'error': 'Enter 2 letters (e.g. US, GB, DE)'})
                        elif code in (19, 6) and ready and session_data is not None:
                            show_password = not show_password
                            draw({**session_data, 'show_password': show_password})
            if proc.stdout in readable:
                chunk = os.read(proc.stdout.fileno(), 4096)
                if not chunk:
                    break
                buffer += chunk
                if len(buffer) > 8192:
                    raise RuntimeError('Invalid session response')
                while b'\n' in buffer and not ready:
                    line, buffer = buffer.split(b'\n', 1)
                    if not line.strip():
                        continue
                    msg = json.loads(line)
                    if msg.get('prompt') == 'country':
                        prompt_mode = 'country'
                        country_code = ''
                        draw({'prompt': 'country', 'code': ''})
                    else:
                        session_data = msg
                        draw({**session_data, 'show_password': show_password})
                        ready = True
            if ready and time.monotonic() > heartbeat:
                proc.stdin.write(b'alive\n')
                proc.stdin.flush()
                heartbeat = time.monotonic() + 3
            if not ready and prompt_mode is None and time.monotonic() > deadline:
                raise RuntimeError('Startup timed out')
        if running:
            draw({'message': 'Unable to run. See session log.', 'detail': 'Press ESC to return.'})
            while running:
                if select.select([key], [], [], 0.5)[0]:
                    events = os.read(key, 24 * 32)
                    for offset in range(0, len(events), 24):
                        _, _, kind, code, value = struct.unpack('llHHi', events[offset:offset + 24])
                        if kind == 1 and code == 1 and value == 1:
                            stop()
    finally:
        if proc is not None:
            draw({'message': 'Stopping Network Tap...', 'detail': 'Restoring previous Wi-Fi'})
            proc.stdin.close()
            try:
                proc.wait(timeout=180)
            except subprocess.TimeoutExpired:
                pass  # The systemd session still owns cleanup.
        os.close(key)


if __name__ == '__main__':
    main()
