import hmac

def check(password, expected):
    return hmac.compare_digest(password, expected)
