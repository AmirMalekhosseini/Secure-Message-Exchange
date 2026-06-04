import random
import rsa_utils

# Mandated Phase 2 parameters
P = 65521
G = 11

def diffie_hellman_exchange(user_A, user_B, ca_public_key):
    """
    Simulates a secure, authenticated Diffie-Hellman key exchange.
    """
    print(f"--- Starting Authenticated DH Exchange between {user_A.name} and {user_B.name} ---")
    
    # 1. User A generates DH parameters
    a_private = random.randint(2, P - 2)
    A_public = pow(G, a_private, P)
    
    # A hashes and signs their public DH value
    A_hash = rsa_utils.simple_hash(str(A_public))
    A_signature = rsa_utils.sign_data(A_hash, user_A.private_key)
    
    # 2. User B generates DH parameters
    b_private = random.randint(2, P - 2)
    B_public = pow(G, b_private, P)
    
    # B hashes and signs their public DH value
    B_hash = rsa_utils.simple_hash(str(B_public))
    B_signature = rsa_utils.sign_data(B_hash, user_B.private_key)
    
    # --- EXCHANGE HAPPENS HERE ---
    
    # 3. User B receives A's data and verifies it
    if not user_B.verify_certificate(ca_public_key, user_A.certificate):
        raise Exception(f"{user_A.name}'s certificate is invalid!")
        
    A_received_hash = rsa_utils.simple_hash(str(A_public))
    A_public_rsa_key = user_A.certificate["public_key"]
    if not rsa_utils.verify_signature(A_received_hash, A_signature, A_public_rsa_key):
        raise Exception(f"{user_A.name}'s DH signature is invalid!")
    print(f"[{user_B.name}] Successfully verified {user_A.name}'s certificate and DH signature.")

    # 4. User A receives B's data and verifies it
    if not user_A.verify_certificate(ca_public_key, user_B.certificate):
        raise Exception(f"{user_B.name}'s certificate is invalid!")
        
    B_received_hash = rsa_utils.simple_hash(str(B_public))
    B_public_rsa_key = user_B.certificate["public_key"]
    if not rsa_utils.verify_signature(B_received_hash, B_signature, B_public_rsa_key):
        raise Exception(f"{user_B.name}'s DH signature is invalid!")
    print(f"[{user_A.name}] Successfully verified {user_B.name}'s certificate and DH signature.")

    # 5. Both calculate the shared secret K
    K_A = pow(B_public, a_private, P)
    K_B = pow(A_public, b_private, P)
    
    if K_A != K_B:
        raise Exception("Fatal Error: Shared keys do not match!")
        
    # 6. Extract the 16-bit master key
    master_key = K_A % (2**16)
    print(f"--- Exchange Complete ---")
    
    return master_key
