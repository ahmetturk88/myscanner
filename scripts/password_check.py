"""Measure the password check (password-guess-v1 with our Turkish word list).

Uses the same estimator (zxcvbn), word list and report as the website, whose browser runs
the same checks. Nothing is sent anywhere: the leak check is not used here.
Run it inside the web container:
    dc exec -T web python scripts/password_check.py

1. Passwords people really pick (Turkish names, teams, cities, dates, keyboard paths) must come out weak.
2. Random passwords and passphrases from our generators must come out strong.
Any row marked ! is a mistake to fix.
"""
import os
import secrets
import string
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

WEAK = ['123456', 'qwerty', 'sifre123', 'Şifre123', 'parola1', 'galatasaray', 'Galatasaray1905', 'fenerbahce1907',
        'Besiktas1903!', 'cimbom', 'istanbul34', 'Ankara06', 'izmir35', 'Ahmet1990', 'mehmet123', 'ayse1985',
        'zeynep2010', 'askim', 'Canim123', 'sevgilim1', 'turkiye1923', 'Ataturk1881', 'asdasd', 'qweasd123',
        '1q2w3e4r', '12.04.1995', 'aaaaaa', 'abc123', 'Elif2015!', 'Deniz123']
SYMBOLS = '!@#$%&*-_'


def random_password(size=16):
    chars = string.ascii_letters + string.digits + SYMBOLS
    return ''.join(secrets.choice(chars) for _ in range(size))


def passphrase(words):
    """The website's generator: six random words, one capitalised, and two digits."""
    chosen = [secrets.choice(words) for _ in range(6)]
    big = secrets.randbelow(6)
    chosen[big] = chosen[big].capitalize()
    return '-'.join(chosen) + f'-{secrets.randbelow(100):02d}'


def main():
    import json
    from zxcvbn import zxcvbn
    from services.password_analyzer import device_summary, pattern_codes, turkish_words
    from services.simple_report_view import plain_password_report
    turkish = turkish_words()
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(root, 'static', 'password_words.json'), encoding='utf-8') as handle:
        phrase_words = json.load(handle)['passphrase']
    print(f'Turkish words: {len(turkish)}   passphrase words: {len(phrase_words)}\n')

    def judge(password):
        estimate = zxcvbn(password, max_length=128, user_inputs=turkish)
        result = device_summary({'length': len(password), 'rank': int(estimate['score']),
                                 'guesses_log10': float(estimate['guesses_log10']),
                                 'patterns': pattern_codes(estimate['sequence']), 'pwned': {'status': 'skipped'}})
        plain = plain_password_report(result)
        took = next((c['result'] for c in plain['checks'] if c['name'] == 'Time to guess'), '-')
        return int(estimate['score']), plain['label'], took, pattern_codes(estimate['sequence'])

    mistakes, turkish_seen = 0, 0
    print('Weak passwords (must be WEAK):')
    for password in WEAK:
        rank, label, took, kinds = judge(password)
        ok = rank < 3
        mistakes += not ok
        turkish_seen += 'turkish' in kinds
        print(f"{' ' if ok else '!'} {password:<18} {label:<9} {took:<20} {', '.join(kinds)}")
    print('\nGenerated (must be STRONG; shown only by length):')
    for name, make in (('random 16', random_password), ('random 24', lambda: random_password(24)),
                       ('passphrase', lambda: passphrase(phrase_words))):
        for _ in range(20):
            rank, label, took, kinds = judge(make())
            ok = rank >= 3
            mistakes += not ok
            if not ok:
                print(f'! {name:<18} {label:<9} {took}')
        print(f'  {name:<18} 20 checked')
    total = len(WEAK) + 60
    print(f'\nTurkish words recognised in {turkish_seen} of {len(WEAK)} weak passwords')
    print(f'{total - mistakes}/{total} correct')
    print('PASS' if not mistakes else f'FAIL {mistakes}')
    return 1 if mistakes else 0


if __name__ == '__main__':
    sys.exit(main())
