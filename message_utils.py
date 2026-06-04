import feistel_cipher

def text_to_padded_blocks(text):
    """Converts a string to ASCII bytes, pads it, and chunks it into 16-bit blocks."""
    # Convert string to byte array (ASCII)
    data = bytearray(text, 'ascii')
    
    # Apply ISO/IEC 7816 padding
    # 1. Always append a 10000000 byte (0x80 or 128)
    data.append(0x80)
    
    # 2. Append 00000000 bytes until the total length is a multiple of 2 bytes (16 bits)
    while len(data) % 2 != 0:
        data.append(0x00)
        
    # Divide into 16-bit blocks
    blocks = []
    for i in range(0, len(data), 2):
        # Shift the first byte left by 8 bits and OR it with the second byte
        block_16 = (data[i] << 8) | data[i+1]
        blocks.append(block_16)
        
    return blocks

def unpad_blocks_to_text(blocks):
    """Converts 16-bit blocks back to bytes, removes padding, and decodes to text."""
    data = bytearray()
    
    # Convert 16-bit integers back into individual bytes
    for block in blocks:
        data.append((block >> 8) & 0xFF)
        data.append(block & 0xFF)
        
    # Remove padding: Traverse backwards to find the 0x80 byte
    for i in range(len(data) - 1, -1, -1):
        if data[i] == 0x80:
            # Slice off the 0x80 byte and everything after it
            data = data[:i]
            break
            
    # Decode back to an ASCII string
    return data.decode('ascii')

def encrypt_message(text, master_key):
    """Takes a raw string, pads it, and encrypts each block."""
    blocks = text_to_padded_blocks(text)
    encrypted_blocks = [feistel_cipher.encrypt_block(b, master_key) for b in blocks]
    return encrypted_blocks

def decrypt_message(encrypted_blocks, master_key):
    """Decrypts a list of blocks, unpads them, and returns the raw string."""
    decrypted_blocks = [feistel_cipher.decrypt_block(b, master_key) for b in encrypted_blocks]
    return unpad_blocks_to_text(decrypted_blocks)
