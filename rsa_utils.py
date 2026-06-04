import random

def is_prime(num):
    if num < 2: return False
    for i in range(2, int(num ** 0.5) + 1):
        if num % i == 0: return False
    return True

def generate_prime():
    """Generates a random prime between 50 and 200."""
    primes = [i for i in range(50, 201) if is_prime(i)]
    return random.choice(primes)

def gcd(a, b):
    while b != 0:
        a, b = b, a % b
    return a

def extended_gcd(a, b):
    """Extended Euclidean Algorithm to find modular inverse."""
    if a == 0:
        return b, 0, 1
    else:
        gcd_val, x, y = extended_gcd(b % a, a)
        return gcd_val, y - (b // a) * x, x

def mod_inverse(e, phi):
    gcd_val, x, y = extended_gcd(e, phi)
    if gcd_val != 1:
        raise ValueError("Modular inverse does not exist")
    return x % phi

def generate_rsa_keypair():
    """Generates RSA public (e, n) and private (d, n) keys."""
    p = generate_prime()
    q = generate_prime()
    while p == q:
        q = generate_prime()
        
    n = p * q
    phi = (p - 1) * (q - 1)
    e = 257  # Suggested by the project document
    
    # Ensure e and phi are coprime
    if gcd(e, phi) != 1:
        return generate_rsa_keypair()
        
    d = mod_inverse(e, phi)
    return ((e, n), (d, n))

def simple_hash(data_string):
    """Splits string into 8-bit chars and XORs them to return a value 0-255."""
    hash_value = 0
    for char in str(data_string):
        hash_value ^= ord(char)
    return hash_value

def sign_data(data_hash, private_key):
    d, n = private_key
    return pow(data_hash, d, n)

def verify_signature(data_hash, signature, public_key):
    e, n = public_key
    return pow(signature, e, n) == data_hash
