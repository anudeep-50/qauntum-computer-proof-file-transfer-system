import os
import sys
import hmac
import hashlib
import threading
import requests
import time  # For measuring transfer time
from flask import Flask, request, send_file
from werkzeug.utils import secure_filename
from tkinter import Tk
from tkinter.filedialog import askopenfilename
from crypto_utils import generate_kyber_keys, encrypt_file, decrypt_file

HMAC_SECRET = b'super_secret_shared_key_256_bits'  # Shared secret key for HMAC

UPLOAD_FOLDER = 'uploads'
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

app = Flask(__name__)
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER

# Generate Kyber public/private key pair
kyber_public_key, kyber_private_key = generate_kyber_keys()
print("🔑 Kyber Public Key (hex):", kyber_public_key.hex())
print("🔐 Kyber Private Key (hex):", kyber_private_key.hex())


def select_file():
    root = Tk()
    root.withdraw()  # Hide the main window
    file_path = askopenfilename(title="Select a file to send")
    root.destroy()
    return file_path

def generate_hmac(data: bytes, key: bytes):
    return hmac.new(key, data, hashlib.sha256).digest()

def get_device_unlock_key():
    return input("Enter the device unlock key: ")

def send_file_to_peer(peer_ip):
    file_path = select_file()
    if not file_path:
        print("❌ No file selected.")
        return

    with open(file_path, 'rb') as f:
        file_data = f.read()

    try:
        res = requests.get(f"https://{peer_ip}/kyber-public", verify=False)
        peer_public_key = bytes.fromhex(res.text)
    except Exception as e:
        print("❌ Could not get peer's Kyber key:", e)
        return

    unlock_key = get_device_unlock_key()
    expected_unlock_key = "admin"  # Replace this with your actual unlock key

    if unlock_key != expected_unlock_key:
        print("❌ Incorrect device unlock key. Aborting transfer.")
        return

    nonce, ciphertext, tag, kem_ct = encrypt_file(file_data, peer_public_key)
    full_data = nonce + tag + kem_ct + ciphertext

    encrypted_filename = "encrypted_" + os.path.basename(file_path)
    with open(encrypted_filename, 'wb') as f:
        f.write(full_data)
    print(f"📁 Encrypted file saved as: {encrypted_filename}")

    hmac_header = generate_hmac(full_data, HMAC_SECRET).hex()

    files = {'file': (os.path.basename(file_path), full_data)}
    headers = {'X-Auth-HMAC': hmac_header}

    print(f"📤 Sending file to {peer_ip}...")

    start_time = time.time()  # Start timing

    try:
        res = requests.post(f"https://{peer_ip}/upload", files=files, headers=headers, verify=False)
        elapsed_time = time.time() - start_time  # Stop timing

        if res.status_code == 200:
            out_filename = "received_" + os.path.basename(file_path)
            with open(out_filename, 'wb') as f:
                f.write(res.content)
            print(f"✅ File transferred and saved as: {out_filename}")
            print(f"⏱️ Transfer time: {elapsed_time:.2f} seconds")
        else:
            print("❌ Transfer failed:", res.text)
    except Exception as e:
        print("❌ File transfer error:", e)

@app.route('/kyber-public', methods=['GET'])
def get_public_key():
    return kyber_public_key.hex()

@app.route('/upload', methods=['POST'])
def receive_file():
    if 'file' not in request.files:
        return 'No file uploaded', 400

    received_hmac = request.headers.get('X-Auth-HMAC')
    if not received_hmac:
        return 'Missing authentication header', 403

    file = request.files['file']
    file_data = file.read()

    encrypted_filename = "received_encrypted_" + file.filename
    with open(encrypted_filename, 'wb') as f:
        f.write(file_data)
    print(f"📁 Encrypted file saved as: {encrypted_filename}")

    expected_hmac = hmac.new(HMAC_SECRET, file_data, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(received_hmac, expected_hmac):
        return 'HMAC verification failed', 403

    nonce = file_data[:16]
    tag = file_data[16:32]
    kem_ct = file_data[32:32+768]  # Kyber-512
    ciphertext = file_data[32+768:]

    try:
        decrypted = decrypt_file(nonce, ciphertext, tag, kem_ct, kyber_private_key)
    except Exception as e:
        return f"❌ Decryption failed: {str(e)}", 500

    filename = secure_filename("decrypted_" + file.filename)
    path = os.path.join(UPLOAD_FOLDER, filename)
    with open(path, 'wb') as f:
        f.write(decrypted)

    return send_file(path, as_attachment=True)

def run_server():
    app.run(host='0.0.0.0', port=5000, ssl_context=('cert.pem', 'key.pem'))

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python app.py <your_mode> [peer_ip]")
        print("Modes: serve / send")
        sys.exit(1)

    mode = sys.argv[1]

    if mode == 'serve':
        print("🔒 Starting HTTPS server with quantum-safe decryption...")
        run_server()

    elif mode == 'send':
        if len(sys.argv) < 3:
            print("Usage for send: python app.py send <peer_ip>")
            sys.exit(1)
        peer_ip = sys.argv[2]

        threading.Thread(target=run_server, daemon=True).start()
        send_file_to_peer(peer_ip)

    else:
        print("❌ Invalid mode. Use 'serve' or 'send'.")
