import streamlit as st
import pandas as pd
import joblib
import os
import json
from datetime import datetime
import crypto_engine
from cryptography.hazmat.primitives import serialization

# -------------------------------------------------
# CONFIGURATION
# -------------------------------------------------

DATA_FILE = "email_database.json"
KEYS_DIR = "keys"

USERS = ["Alice", "Bob", "Charlie", "Dave"]

# Mailbox IDs (server-visible pseudonyms)
MAILBOXES = {
    "Alice": "mbx_f9a1",
    "Bob": "mbx_77c2",
    "Charlie": "mbx_a332",
    "Dave": "mbx_19de"
}
REVERSE_MAILBOX = {v: k for k, v in MAILBOXES.items()}

# Ensure folders exist
os.makedirs(KEYS_DIR, exist_ok=True)
if not os.path.exists(DATA_FILE):
    with open(DATA_FILE, "w") as f:
        json.dump([], f)

# -------------------------------------------------
# LOAD ML MODELS
# -------------------------------------------------

try:
    model = joblib.load("phishing_model.pkl")
    vectorizer = joblib.load("tfidf_vectorizer.pkl")
    st.session_state["ml_active"] = True
except Exception as e:
    st.session_state["ml_active"] = False
    st.warning("⚠️ Phishing ML model not loaded")

# -------------------------------------------------
# DATABASE HELPERS
# -------------------------------------------------

def load_db():
    try:
        with open(DATA_FILE, "r") as f:
            return json.load(f)
    except:
        return []

def save_to_db(email_obj):
    db = load_db()
    db.append(email_obj)
    with open(DATA_FILE, "w") as f:
        json.dump(db, f, indent=4)

# -------------------------------------------------
# KEY MANAGEMENT (SIMULATION)
# -------------------------------------------------

def get_keys(username):
    priv_path = f"{KEYS_DIR}/{username}_private.pem"
    pub_path = f"{KEYS_DIR}/{username}_public.pem"

    if os.path.exists(priv_path):
        with open(priv_path, "rb") as f:
            private_key = serialization.load_pem_private_key(
                f.read(), password=None
            )
        with open(pub_path, "rb") as f:
            public_key = serialization.load_pem_public_key(f.read())
    else:
        private_key, public_key = crypto_engine.generate_key_pair()

        with open(priv_path, "wb") as f:
            f.write(
                private_key.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.PKCS8,
                    encryption_algorithm=serialization.NoEncryption(),
                )
            )

        with open(pub_path, "wb") as f:
            f.write(
                public_key.public_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo,
                )
            )

    return private_key, public_key

# -------------------------------------------------
# UI LAYOUT
# -------------------------------------------------

st.set_page_config(page_title="SecureMail", layout="wide", page_icon="🛡️")
st.title("🛡️ PhishGuard: Secure & Anonymous Mail Prototype")

st.sidebar.header("User Simulation")
current_user = st.sidebar.selectbox("Log in as:", USERS)

user_priv, user_pub = get_keys(current_user)

tab_compose, tab_inbox, tab_admin = st.tabs(
    ["📝 Compose", "📥 Inbox", "👁️ Admin View"]
)

# -------------------------------------------------
# TAB 1: COMPOSE & SEND
# -------------------------------------------------

with tab_compose:
    st.subheader(f"New Message from {current_user}")

    with st.form("compose_form"):
        recipient = st.selectbox(
            "To:", [u for u in USERS if u != current_user]
        )
        email_text = st.text_area("Message:", height=150)

        send_btn = st.form_submit_button("Encrypt & Send")

        if send_btn:
            # --- PHISHING CHECK ---
            if st.session_state.get("ml_active", False):
                email_vec = vectorizer.transform([email_text])
                prediction = model.predict(email_vec)[0]
                if prediction == 1:
                    st.error("🚫 BLOCKED: Message looks like phishing.")
                    st.stop()

            # --- ENCRYPTED PAYLOAD ---
            payload = json.dumps({
                "real_sender": current_user,
                "message": email_text
            })

            _, recipient_pub = get_keys(recipient)

            encrypted_payload = crypto_engine.encrypt_message(
                payload, recipient_pub
            )

            signature = crypto_engine.sign_ciphertext(
                encrypted_payload, user_priv
            )

            email_obj = {
                "timestamp": datetime.now().isoformat(),
                "sender_mbx": "anonymous",
                "receiver_mbx": MAILBOXES[recipient],
                "payload": encrypted_payload,
                "signature": signature
            }

            save_to_db(email_obj)
            st.success("📨 Encrypted & sent anonymously")

# -------------------------------------------------
# TAB 2: INBOX
# -------------------------------------------------

with tab_inbox:
    st.subheader(f"📥 Inbox for {current_user}")

    my_mbx = MAILBOXES[current_user]
    my_emails = [
        e for e in load_db() if e["receiver_mbx"] == my_mbx
    ]

    if not my_emails:
        st.info("No messages.")
    else:
        for mail in reversed(my_emails):
            with st.expander(f"Message | {mail['timestamp']}"):
                try:
                    decrypted = crypto_engine.decrypt_message(
                        mail["payload"], user_priv
                    )
                    data = json.loads(decrypted)

                    real_sender = data["real_sender"]
                    message = data["message"]

                    st.markdown("### 🔓 Decrypted Message")
                    st.success(message)
                    st.info(f"🕵️ True Sender: **{real_sender}**")

                    _, sender_pub = get_keys(real_sender)

                    valid = crypto_engine.verify_ciphertext(
                        mail["payload"],
                        mail["signature"],
                        sender_pub
                    )

                    if valid:
                        st.success("✅ Signature verified")
                    else:
                        st.error("❌ Signature invalid")

                except Exception:
                    st.error("❌ Decryption failed")

# -------------------------------------------------
# TAB 3: ADMIN VIEW
# -------------------------------------------------

with tab_admin:
    st.subheader("🕵️ Server / Admin View")
    st.warning(
        "This is ALL the server can see — no identities, no plaintext."
    )
    st.dataframe(pd.DataFrame(load_db()))
