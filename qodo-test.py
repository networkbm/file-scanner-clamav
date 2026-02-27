# Intentional Qodo test violations

API_KEY = "sk_test_123456789"  # hardcoded secret

try:
    print("test")
except:
    pass  # empty catch

def process_file(path):
    return open(path).read()  # unvalidated input
