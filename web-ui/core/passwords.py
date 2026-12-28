"""What a new password has to be, the monitor sign-in's too (DEVELOPMENT.md §6): long enough, and
none of those that are tried first. A stored one, or one from a variable, goes on working.
"""

MIN_LENGTH = 8

# The first guesses anybody makes, of 8 characters or more. nginx slows what comes after them.
FIRST_GUESSES = """
    12345678 123456789 1234567890 12345678910 123123123 12341234 12344321 11223344 1122334455 123454321
    87654321 987654321 9876543210 147258369 123654789 159753159 11111111 111111111 00000000 000000000
    22222222 55555555 66666666 77777777 88888888 99999999 1q2w3e4r 1q2w3e4r5t 1qaz2wsx 1qazxsw2 q1w2e3r4
    q1w2e3r4t5 qwertyui qwertyuiop qwerty12 qwerty123 qwerty1234 qwerty12345 qwer1234 1234qwer asdfghjk
    asdfghjkl asdf1234 zxcvbnm1 zxcvbnm123 abcd1234 abc12345 abc123456 abcdefgh a1234567 a12345678 a123456789
    aa123456 aa12345678 password password1 password12 password123 password1234 password! passw0rd p@ssword
    p@ssw0rd pass1234 passwort changeme changeme1 changeme123 letmein1 letmein123 welcome1 welcome123
    iloveyou iloveyou1 iloveyou2 sunshine princess football baseball superman starwars trustno1 whatever
    computer internet chocolate liverpool michelle jennifer charlie1 dragon123 monkey123 samsung1
    admin123 admin1234 admin12345 admin123456 adminadmin administrator rootroot root1234 user1234 test1234
    testtest default1 secret123 dashboard monitor1 wireguard wireguard1 amnezia1 amnezia123 amneziawg amneziavpn
"""
COMMON = frozenset(FIRST_GUESSES.split())


def weakness(password):
    """Why `password` is not good enough for a new one, as the end of "The password ...", or None."""
    if len(password) < MIN_LENGTH:
        return f"must be at least {MIN_LENGTH} characters; longer is better, and a few words are fine"
    if not password.strip():
        return "must be more than spaces"
    if password.strip().casefold() in COMMON:
        return "is one of the first that anybody tries"
    return None
