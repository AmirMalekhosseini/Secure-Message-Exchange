import rsa_utils

class User:
    def __init__(self, name):
        self.name = name
        self.public_key = None
        self.private_key = None
        self.certificate = None
        
    def generate_keys(self):
        self.public_key, self.private_key = rsa_utils.generate_rsa_keypair()

    def verify_certificate(self, ca_public_key, target_certificate):
        """Verifies the CA signature on another user's certificate."""
        user_id = target_certificate["user_id"]
        e, n = target_certificate["public_key"]
        signature = target_certificate["ca_signature"]
        
        cert_data = f"{user_id}||{n}||{e}"
        cert_hash = rsa_utils.simple_hash(cert_data)
        
        return rsa_utils.verify_signature(cert_hash, signature, ca_public_key)


class CA:
    def __init__(self):
        self.public_key, self.private_key = rsa_utils.generate_rsa_keypair()
        
    def issue_certificate(self, user):
        """Creates a certificate by hashing 'user_id||n||e' and signing it."""
        if not user.public_key:
            raise ValueError("User must generate keys first.")
            
        e, n = user.public_key
        cert_data = f"{user.name}||{n}||{e}"
        cert_hash = rsa_utils.simple_hash(cert_data)
        
        signature = rsa_utils.sign_data(cert_hash, self.private_key)
        
        user.certificate = {
            "user_id": user.name,
            "public_key": user.public_key,
            "ca_signature": signature
        }
        return user.certificate
