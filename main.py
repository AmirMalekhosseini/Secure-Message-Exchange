import core_system
import phase2_dh
import message_utils
import sys

def show_menu():
    print("\n" + "="*30)
    print("  SECURE CRYPTOGRAPHY SYSTEM  ")
    print("="*30)
    print("1. Initialize system (generate keys & certificates)")
    print("2. Establish shared key (DH exchange with authentication)")
    print("3. Encrypt a message (A -> B)")
    print("4. Decrypt a message (B)")
    print("5. Show current status")
    print("6. Exit")
    print("="*30)

def main():
    # Application State
    ca = None
    user_A = None
    user_B = None
    master_key = None
    last_encrypted_blocks = None

    while True:
        show_menu()
        choice = input("Choice: ").strip()

        if choice == '1':
            print("\n--- Initializing System ---")
            ca = core_system.CA()
            print("CA keys generated.")
            
            user_A = core_system.User("Alice")
            user_A.generate_keys()
            print("User A (Alice) keys generated.")
            
            user_B = core_system.User("Bob")
            user_B.generate_keys()
            print("User B (Bob) keys generated.")
            
            ca.issue_certificate(user_A)
            print("Certificate issued for Alice.")
            
            ca.issue_certificate(user_B)
            print("Certificate issued for Bob.")
            
            # Self-verification as requested by the doc
            user_A.verify_certificate(ca.public_key, user_A.certificate)
            user_B.verify_certificate(ca.public_key, user_B.certificate)
            print("System initialized successfully.")

        elif choice == '2':
            if not ca or not user_A or not user_B:
                print("\nError: Please initialize the system (Option 1) first.")
                continue
                
            try:
                master_key = phase2_dh.diffie_hellman_exchange(user_A, user_B, ca.public_key)
                print(f"Shared Master Key successfully established: {master_key}")
            except Exception as e:
                print(f"\nDH Exchange Failed: {e}")

        elif choice == '3':
            if master_key is None:
                print("\nError: Please establish a shared key (Option 2) first.")
                continue
                
            text = input("\nEnter the message to encrypt: ")
            last_encrypted_blocks = message_utils.encrypt_message(text, master_key)
            print("\nMessage Encrypted Successfully!")
            print(f"Encrypted Blocks: {last_encrypted_blocks}")

        elif choice == '4':
            if master_key is None:
                print("\nError: Please establish a shared key (Option 2) first.")
                continue
                
            blocks_input = input("\nEnter encrypted blocks separated by commas (e.g., 37481, 53935): ")
            try:
                # Convert comma-separated string to list of integers
                blocks = [int(x.strip()) for x in blocks_input.split(',')]
                decrypted_text = message_utils.decrypt_message(blocks, master_key)
                print(f"\nDecrypted Message: '{decrypted_text}'")
            except Exception as e:
                print(f"\nDecryption Error. Check your input format. Details: {e}")

        elif choice == '5':
            print("\n--- Current System Status ---")
            print(f"CA Public Key: {ca.public_key if ca else 'Not generated'}")
            print(f"User A Public Key: {user_A.public_key if user_A else 'Not generated'}")
            print(f"User B Public Key: {user_B.public_key if user_B else 'Not generated'}")
            
            if user_A and user_A.certificate:
                print("Certificates: Issued and Verified")
            else:
                print("Certificates: Not issued")
                
            print(f"Master Key: {master_key if master_key else 'Not established'}")
            print(f"Last Encrypted Blocks: {last_encrypted_blocks if last_encrypted_blocks else 'None'}")

        elif choice == '6':
            print("\nExiting system. Goodbye!")
            sys.exit(0)
            
        else:
            print("\nInvalid choice. Please enter a number between 1 and 6.")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nProgram interrupted. Exiting.")
        sys.exit(0)
