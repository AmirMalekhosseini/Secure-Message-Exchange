
# Custom 4x4 S-Box derived from the project document table
SBOX = [2, 1, 7, 4, 8, 15, 14, 3, 13, 10, 9, 11, 6, 5, 12, 0]

# Permutation array: Bit 'i' moves to position 'P_BOX[i]'
P_BOX = [7, 3, 5, 1, 6, 2, 4, 0]

def generate_round_keys(master_key, num_rounds=4):
    """Extracts 8-bit round keys from the 16-bit master key."""
    keys = []
    for i in range(1, num_rounds + 1):
        # Ki = ((master_key >> i) XOR (master_key >> (i+4))) & 0xFF
        k_i = ((master_key >> i) ^ (master_key >> (i + 4))) & 0xFF
        keys.append(k_i)
    return keys

def permute_bits(value):
    """Applies the bit-level permutation to an 8-bit value."""
    out = 0
    for i in range(8):
        bit_i = (value >> i) & 1
        out |= (bit_i << P_BOX[i])
    return out

def f_function(right_half, round_key):
    """The core Feistel round function F."""
    # 1. XOR with round key
    x = right_half ^ round_key
    
    # 2. Split into 4-bit halves and pass through S-Box
    h = SBOX[x >> 4]
    l = SBOX[x & 0x0F]
    
    # 3. Recombine and apply bit permutation
    tmp = (h << 4) | l
    return permute_bits(tmp)

def encrypt_block(block_16bit, master_key, num_rounds=4):
    """Encrypts a single 16-bit block."""
    keys = generate_round_keys(master_key, num_rounds)
    
    left = (block_16bit >> 8) & 0xFF
    right = block_16bit & 0xFF
    
    for i in range(num_rounds):
        next_left = right
        next_right = left ^ f_function(right, keys[i])
        left, right = next_left, next_right
        
    # Standard Feistel output recombines as (Right || Left) 
    # to allow decryption with the exact same structure.
    return (right << 8) | left

def decrypt_block(block_16bit, master_key, num_rounds=4):
    """Decrypts a single 16-bit block using reversed round keys."""
    keys = generate_round_keys(master_key, num_rounds)
    keys.reverse()  # Reverse the keys for decryption
    
    left = (block_16bit >> 8) & 0xFF
    right = block_16bit & 0xFF
    
    for i in range(num_rounds):
        next_left = right
        next_right = left ^ f_function(right, keys[i])
        left, right = next_left, next_right
        
    return (right << 8) | left
