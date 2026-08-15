import os
import tempfile
import streamlit as st

from crypto import encrypt_message, decrypt_message, get_payload_size, HEADER_SIZE
from stego_lsb.WavSteg import hide_data, recover_data


# ============================================================
# PAGE CONFIGURATION
# ============================================================

st.set_page_config(
    page_title="Secure Audio Steganography",
    page_icon="🔐",
    layout="wide"
)


# ============================================================
# CUSTOM STYLING
# ============================================================

st.markdown("""
<style>

.main-title {
    text-align: center;
    font-size: 42px;
    font-weight: 700;
    color: #2563eb;
    margin-bottom: 5px;
}

.subtitle {
    text-align: center;
    color: #64748b;
    font-size: 17px;
    margin-bottom: 30px;
}

.section-title {
    font-size: 24px;
    font-weight: 700;
    color: #1e293b;
    margin-top: 10px;
}

.success-box {
    padding: 18px;
    border-radius: 10px;
    background-color: #dcfce7;
    border: 1px solid #22c55e;
    color: #166534;
}

.info-box {
    padding: 18px;
    border-radius: 10px;
    background-color: #eff6ff;
    border: 1px solid #3b82f6;
    color: #1e40af;
}

</style>
""", unsafe_allow_html=True)


# ============================================================
# TITLE
# ============================================================

st.markdown(
    '<div class="main-title">🔐 Secure Audio Steganography</div>',
    unsafe_allow_html=True
)

st.markdown(
    '<div class="subtitle">'
    'AES-256-GCM Encryption + 1-LSB Audio Steganography'
    '</div>',
    unsafe_allow_html=True
)


# ============================================================
# SIDEBAR - PROJECT INFORMATION
# ============================================================

with st.sidebar:

    st.header("🔐 Security")

    st.write("**Encryption:** AES-256-GCM")

    st.write("**Key Derivation:** PBKDF2-HMAC-SHA256")

    st.write("**Steganography:** LSB")

    st.write("**LSBs Used:** 1")

    st.write("**Authentication:** GCM Authentication Tag")

    st.divider()

    st.info(
        "The secret message is encrypted first and "
        "then hidden inside the WAV audio."
    )


# ============================================================
# TWO MAIN TABS
# ============================================================

encrypt_tab, extract_tab, analysis_tab = st.tabs(
    [
        "🔐 Encrypt & Hide",
        "🔓 Extract & Decrypt",
        "📊 Project Information"
    ]
)


# ============================================================
# ENCRYPT & HIDE
# ============================================================

with encrypt_tab:

    st.markdown(
        '<div class="section-title">🔐 Encrypt & Hide</div>',
        unsafe_allow_html=True
    )

    st.write(
        "Encrypt a text file and hide the encrypted payload "
        "inside a WAV audio file."
    )

    secret_file = st.file_uploader(
        "1. Select secret text file",
        type=["txt"],
        key="secret_file"
    )

    original_wav = st.file_uploader(
        "2. Select original WAV audio",
        type=["wav"],
        key="original_wav"
    )

    password = st.text_input(
        "3. Enter password",
        type="password",
        key="encrypt_password"
    )

    if st.button(
        "🔐 ENCRYPT & EMBED",
        type="primary",
        use_container_width=True
    ):

        if secret_file is None:
            st.error("Please select a secret text file.")
        elif original_wav is None:
            st.error("Please select an original WAV file.")
        elif not password:
            st.error("Please enter a password.")
        else:

            temp_files = []

            try:

                with tempfile.NamedTemporaryFile(
                    delete=False,
                    suffix=".txt"
                ) as f:
                    f.write(secret_file.getvalue())
                    message_path = f.name

                temp_files.append(message_path)

                with tempfile.NamedTemporaryFile(
                    delete=False,
                    suffix=".wav"
                ) as f:
                    f.write(original_wav.getvalue())
                    input_wav_path = f.name

                temp_files.append(input_wav_path)

                # Read plaintext
                with open(message_path, "rb") as f:
                    message = f.read()

                # Encrypt
                encrypted_payload = encrypt_message(
                    message,
                    password
                )

                # Save encrypted payload
                with tempfile.NamedTemporaryFile(
                    delete=False,
                    suffix=".bin"
                ) as f:
                    f.write(encrypted_payload)
                    payload_path = f.name

                temp_files.append(payload_path)

                # Output WAV
                output_wav_path = tempfile.NamedTemporaryFile(
                    delete=False,
                    suffix=".wav"
                ).name

                temp_files.append(output_wav_path)

                # Embed encrypted payload
                hide_data(
                    input_wav_path,
                    payload_path,
                    output_wav_path,
                    1
                )

                with open(output_wav_path, "rb") as f:
                    stego_data = f.read()

                st.success(
                    "✓ Encryption and embedding completed successfully!"
                )

                col1, col2, col3 = st.columns(3)

                with col1:
                    st.metric(
                        "Plaintext",
                        f"{len(message)} bytes"
                    )

                with col2:
                    st.metric(
                        "Encrypted Payload",
                        f"{len(encrypted_payload)} bytes"
                    )

                with col3:
                    st.metric(
                        "LSBs Used",
                        "1"
                    )

                st.download_button(
                    label="⬇️ Download Stego WAV",
                    data=stego_data,
                    file_name="secure_stego.wav",
                    mime="audio/wav",
                    use_container_width=True
                )

            except Exception as e:

                st.error(
                    f"Encryption/embedding failed: {e}"
                )

            finally:

                for path in temp_files:

                    try:
                        if os.path.exists(path):
                            os.remove(path)
                    except Exception:
                        pass


# ============================================================
# EXTRACT & DECRYPT
# ============================================================

with extract_tab:

    st.markdown(
        '<div class="section-title">🔓 Extract & Decrypt</div>',
        unsafe_allow_html=True
    )

    st.write(
        "Extract the encrypted payload from a stego WAV "
        "and decrypt it using the correct password."
    )

    stego_wav = st.file_uploader(
        "1. Select stego WAV",
        type=["wav"],
        key="stego_wav"
    )

    extract_password = st.text_input(
        "2. Enter password",
        type="password",
        key="extract_password"
    )

    if st.button(
        "🔓 EXTRACT & DECRYPT",
        type="primary",
        use_container_width=True
    ):

        if stego_wav is None:
            st.error("Please select a stego WAV file.")

        elif not extract_password:
            st.error("Please enter the password.")

        else:

            temp_files = []

            try:

                # Save uploaded WAV
                with tempfile.NamedTemporaryFile(
                    delete=False,
                    suffix=".wav"
                ) as f:
                    f.write(stego_wav.getvalue())
                    stego_path = f.name

                temp_files.append(stego_path)

                # ------------------------------------------------
                # Extract header
                # ------------------------------------------------

                header_path = stego_path + ".header"

                recover_data(
                    stego_path,
                    header_path,
                    1,
                    HEADER_SIZE
                )

                temp_files.append(header_path)

                with open(header_path, "rb") as f:
                    header = f.read()

                payload_size = get_payload_size(header)

                # ------------------------------------------------
                # Extract complete payload
                # ------------------------------------------------

                payload_path = stego_path + ".payload"

                recover_data(
                    stego_path,
                    payload_path,
                    1,
                    payload_size
                )

                temp_files.append(payload_path)

                with open(payload_path, "rb") as f:
                    payload = f.read()

                # ------------------------------------------------
                # Decrypt
                # ------------------------------------------------

                plaintext = decrypt_message(
                    payload,
                    extract_password
                )

                st.success(
                    "✓ Decryption successful!"
                )

                col1, col2, col3 = st.columns(3)

                with col1:
                    st.metric(
                        "Payload Size",
                        f"{payload_size} bytes"
                    )

                with col2:
                    st.metric(
                        "Recovered Size",
                        f"{len(plaintext)} bytes"
                    )

                with col3:
                    st.metric(
                        "LSBs Used",
                        "1"
                    )

                st.subheader("📄 Recovered Message")

                try:
                    display_text = plaintext.decode("utf-8")

                    st.text_area(
                        "Recovered plaintext",
                        display_text,
                        height=180
                    )

                except UnicodeDecodeError:

                    st.warning(
                        "Recovered data is not valid UTF-8 text."
                    )

                st.download_button(
                    label="⬇️ Download Recovered File",
                    data=plaintext,
                    file_name="recovered.txt",
                    mime="text/plain",
                    use_container_width=True
                )

                st.markdown(
                    '<div class="success-box">'
                    '<b>✓ EXTRACTION SUCCESSFUL</b><br><br>'
                    'The encrypted payload was extracted and '
                    'authenticated successfully.'
                    '</div>',
                    unsafe_allow_html=True
                )

            except ValueError as e:

                st.error(
                    f"❌ Decryption failed: {e}"
                )

            except Exception as e:

                st.error(
                    f"❌ Extraction failed: {e}"
                )

            finally:

                for path in temp_files:

                    try:
                        if os.path.exists(path):
                            os.remove(path)
                    except Exception:
                        pass


# ============================================================
# PROJECT INFORMATION
# ============================================================

with analysis_tab:

    st.markdown(
        '<div class="section-title">📊 Project Information</div>',
        unsafe_allow_html=True
    )

    st.subheader("Steganography")

    st.write(
        "**Method:** Least Significant Bit (LSB)"
    )

    st.write(
        "**LSBs used:** 1"
    )

    st.write(
        "**Audio format:** WAV / PCM"
    )

    st.subheader("Encryption")

    st.write(
        "**Algorithm:** AES-256-GCM"
    )

    st.write(
        "**Key derivation:** PBKDF2-HMAC-SHA256"
    )

    st.write(
        "**Authentication:** GCM authentication tag"
    )

    st.subheader("Security Properties")

    st.write(
        "✓ Wrong passwords are rejected."
    )

    st.write(
        "✓ Modified encrypted payloads are rejected."
    )

    st.write(
        "✓ The password is not stored in the WAV file."
    )

    st.write(
        "✓ The encrypted payload is hidden inside audio samples."
    )

    st.info(
        "This application is intended as a secure audio "
        "steganography demonstration."
    )