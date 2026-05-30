import datetime
from email import policy
from email.parser import BytesParser
from pathlib import Path

import streamlit as st

from analyzers import analyze_email, analyze_url, extract_urls_from_text
from config import (
    SAFE_BROWSING_KEY_LOADED,
    VIRUSTOTAL_KEY_LOADED,
)
from model_loader import get_model_status, url_model_available
from reputation import WHOIS_AVAILABLE
from storage import (
    clear_scan_history,
    get_feedback_history,
    get_scan_history,
    init_db,
    log_feedback,
    log_scan,
)

__all__ = ["analyze_email", "analyze_url", "extract_urls_from_text"]

SAMPLE_URLS = {
    "Benign example": "https://github.com/login",
    "Suspicious URL example": "http://secure-paypal-login.example.xyz/account/verify",
    "IP address URL example": "http://192.168.1.10/login",
}

SAMPLE_EMAILS = {
    "Phishing email example": (
        "From: Security Team <security@example.com>\n"
        "Reply-To: attacker@evil.example\n"
        "Authentication-Results: example.com; spf=fail dkim=fail dmarc=fail\n"
        "Subject: Urgent account verification\n\n"
        "Your account has been suspended. Click here to verify your password: "
        "http://secure-paypal-login.example.xyz/account/verify"
    ),
    "HTML mismatch example": (
        '<a href="https://evil.example/login">https://bank.example</a>'
    ),
    "Benign email example": (
        "From: Updates <updates@example.com>\n"
        "Subject: Weekly project update\n\n"
        "Hi team, the project notes are ready for review."
    ),
}


def check_rate_limit(key, min_seconds=3):
    now = datetime.datetime.utcnow()
    last = st.session_state.get(key)
    if last:
        delta = (now - last).total_seconds()
        if delta < min_seconds:
            st.warning(f"Slow down - wait {int(min_seconds - delta)}s.")
            return False
    st.session_state[key] = now
    return True


def format_status_item(label: str, available: bool, detail: str):
    icon = "[OK]" if available else "[MISSING]"
    st.markdown(f"- {icon} **{label}:** {detail}")


def render_status_panel(expanded: bool = False):
    with st.expander("System / model status", expanded=expanded):
        status = get_model_status()
        url_metadata = status["url_metadata"]
        email_metadata = status["email_metadata"]
        format_status_item(
            "URL model",
            status["url_available"],
            "available" if status["url_available"] else "missing",
        )
        if url_metadata:
            st.caption(
                "URL model: "
                f"{url_metadata.get('model_type', 'trained model')} | "
                f"F1 {url_metadata.get('metrics', {}).get('f1', 0):.3f}"
            )
        format_status_item(
            "Email model",
            status["email_available"],
            "available" if status["email_available"] else "missing",
        )
        if email_metadata:
            st.caption(
                "Email model: "
                f"{email_metadata.get('model_type', 'trained model')} | "
                f"F1 {email_metadata.get('metrics', {}).get('eval_f1', 0):.3f}"
            )
        format_status_item(
            "WHOIS support",
            WHOIS_AVAILABLE,
            "available" if WHOIS_AVAILABLE else "unavailable",
        )
        format_status_item(
            "Google Safe Browsing key",
            SAFE_BROWSING_KEY_LOADED,
            "configured" if SAFE_BROWSING_KEY_LOADED else "missing",
        )
        format_status_item(
            "VirusTotal API key",
            VIRUSTOTAL_KEY_LOADED,
            "configured" if VIRUSTOTAL_KEY_LOADED else "missing",
        )
        with st.expander("Advanced metadata", expanded=False):
            if url_metadata:
                st.markdown("**URL model metadata**")
                st.json(url_metadata)
            if email_metadata:
                st.markdown("**Email model metadata**")
                st.json(email_metadata)
            if not url_metadata and not email_metadata:
                st.info("No model metadata files found yet.")


def init_session_state():
    defaults = {
        "url_input": "",
        "email_text": "",
        "url_result": None,
        "email_result": None,
    }
    for key, value in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = value


def load_url_sample():
    selected = st.session_state.get("selected_url_sample")
    if selected:
        st.session_state["url_input"] = SAMPLE_URLS[selected]
        st.session_state["url_result"] = None


def clear_url_scan():
    st.session_state["url_input"] = ""
    st.session_state["url_result"] = None


def load_email_sample():
    selected = st.session_state.get("selected_email_sample")
    if selected:
        st.session_state["email_text"] = SAMPLE_EMAILS[selected]
        st.session_state["email_result"] = None


def clear_email_scan():
    st.session_state["email_text"] = ""
    st.session_state["email_result"] = None


def use_uploaded_email():
    uploaded_email = st.session_state.get("uploaded_email")
    if uploaded_email is not None:
        st.session_state["email_text"] = decode_uploaded_email(uploaded_email)
        st.session_state["email_result"] = None


def decode_uploaded_email(uploaded_file) -> str:
    content = uploaded_file.read()
    name = uploaded_file.name.lower()
    if name.endswith(".eml"):
        message = BytesParser(policy=policy.default).parsebytes(content)
        header_lines = []
        for header in [
            "From",
            "Reply-To",
            "Return-Path",
            "Subject",
            "Authentication-Results",
        ]:
            value = message.get(header)
            if value:
                header_lines.append(f"{header}: {value}")
        parts = []
        if message.is_multipart():
            for part in message.walk():
                if part.get_content_type() in {"text/plain", "text/html"}:
                    parts.append(part.get_content())
        elif message.get_content_type() in {"text/plain", "text/html"}:
            parts.append(message.get_content())
        if parts:
            return (
                "\n".join(header_lines)
                + "\n\n"
                + "\n\n".join(str(part) for part in parts)
            )
    return content.decode("utf-8", errors="replace")


def render_verdict(result):
    tier = result.get("risk_tier", result.get("label", "Unknown"))
    score = result.get("risk_score")
    language = result.get("confidence_language", "")
    message = f"{tier}"
    if score is not None:
        message += f" ({score}/100)"
    if language:
        message += f" - {language}"
    if tier == "High Risk":
        st.error(message)
    elif tier == "Suspicious":
        st.warning(message)
    elif tier == "Low Risk":
        st.success(message)
    else:
        st.info(message)


def render_risk_breakdown(result):
    components = result.get("risk_components", {})
    if components:
        st.markdown("**Risk score breakdown:**")
        for label, value in components.items():
            st.write(f"- {label}: {value:+g}")


def render_feedback(scan_type, input_data, result):
    with st.expander("Leave feedback", expanded=True):
        st.write(
            "Tell us whether the prediction was correct and add a short note if it was not."
        )
        with st.form(f"{scan_type}_feedback_form"):
            feedback_type = st.radio(
                "Was this result accurate?",
                ["Correct", "False positive", "False negative"],
                index=0,
                horizontal=True,
            )
            comment = st.text_area(
                "Feedback notes (optional)",
                height=90,
                placeholder="Why do you agree or disagree with the result?",
            )
            submitted = st.form_submit_button("Submit feedback")
        if submitted:
            feedback_value = feedback_type.lower().replace(" ", "_")
            if comment:
                feedback_value = f"{feedback_value}: {comment}"
            log_feedback(scan_type, input_data, result["label"], feedback_value)
            st.success("Feedback saved.")


def main():
    init_db()
    st.set_page_config(page_title="PhishGuard AI", layout="centered")
    st.markdown(
        """
        <style>
        body {
            background: radial-gradient(circle at top left, rgba(14, 100, 204, 0.24), transparent 28%),
                        linear-gradient(135deg, #08192f 0%, #0f3f78 45%, #121a36 100%);
        }
        .css-1d391kg, .css-18e3th9, .css-1v3fvcr {
            background-color: rgba(255, 255, 255, 0.08) !important;
            border-radius: 18px;
        }
        .stTextInput>div>div>input, .stTextArea>div>div>textarea {
            color: inherit !important;
        }
        .stCaption, .stText, .stMarkdown, .stHeader {
            color: inherit !important;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )
    st.title("PhishGuard AI")
    st.markdown("**Advanced Phishing Detection | URL + Email + Reputation**")
    init_session_state()

    with st.sidebar:
        st.header("Preferences")
        local_only_mode = st.checkbox(
            "Local-only mode",
            value=False,
            help="Disables WHOIS, SSL, Google Safe Browsing, and VirusTotal checks.",
        )
        sensitivity = st.selectbox(
            "Sensitivity",
            ["Balanced", "Strict", "Lenient"],
            index=0,
            help="Strict catches more suspicious cases; lenient reduces false positives.",
        )
        enable_reputation_checks = st.checkbox(
            "Enable external reputation checks",
            value=not local_only_mode,
            disabled=local_only_mode,
        )
        enable_whois_checks = st.checkbox(
            "Enable domain / SSL reputation checks",
            value=not local_only_mode,
            disabled=local_only_mode,
        )
        enable_email_model = st.checkbox(
            "Use DistilBERT email model",
            value=True,
            help="Loads the email model only when you analyze an email.",
        )
        st.info(
            "Privacy: external reputation checks send scanned URLs to Google Safe "
            "Browsing and VirusTotal when their keys are configured."
        )
        if not WHOIS_AVAILABLE:
            st.info("Install the `whois` package to enable WHOIS and SSL metadata.")
        if not SAFE_BROWSING_KEY_LOADED and not VIRUSTOTAL_KEY_LOADED:
            st.warning(
                "Safe Browsing and VirusTotal checks are disabled until API keys "
                "are configured."
            )
        render_status_panel(expanded=False)
        st.markdown("---")
        st.write("- Use the URL scanner for single link analysis.")
        st.write("- Use the email scanner for phishing content checks.")
        st.write("- Scan history is stored locally.")

    tab1, tab2, tab3 = st.tabs(["URL Scanner", "Email Scanner", "Scan History"])

    with tab1:
        st.subheader("URL Scanner")
        st.caption(
            "Paste the full link exactly as received. For shortened or suspicious "
            "links, avoid opening them in your browser first."
        )
        st.selectbox(
            "Demo URL example",
            [""] + list(SAMPLE_URLS.keys()),
            key="selected_url_sample",
            on_change=load_url_sample,
        )
        st.caption("Select a sample to load it directly into the URL field.")
        st.text_input(
            "Enter URL",
            key="url_input",
            placeholder="https://example.com/login",
        )
        col1, col2 = st.columns([1, 1])
        with col1:
            if st.button("Analyze URL", key="analyze_url_button"):
                if not check_rate_limit("url_scan"):
                    st.stop()
                if not st.session_state["url_input"]:
                    st.warning("Please enter a URL before analysis.")
                else:
                    result = analyze_url(
                        st.session_state["url_input"],
                        enable_reputation_checks=enable_reputation_checks,
                        enable_whois_checks=enable_whois_checks,
                        sensitivity=sensitivity,
                    )
                    st.session_state["url_result"] = result
                    log_scan(
                        "URL",
                        st.session_state["url_input"],
                        result["label"],
                        result["probability"],
                    )
        with col2:
            st.button("Clear", key="clear_url_button", on_click=clear_url_scan)

        result = st.session_state["url_result"]
        if result:
            if result["label"] == "Model unavailable":
                st.error(
                    "URL model unavailable. Ensure `phishing_model.pkl` is present."
                )
            else:
                render_verdict(result)
                st.write("**URL:**", st.session_state["url_input"])
                render_risk_breakdown(result)
                if result["reasons"]:
                    st.markdown("**Risk signals:**")
                    for reason in result["reasons"]:
                        st.write(f"- {reason}")
                else:
                    st.info("No local risk signals were triggered.")

                if result["advice"]:
                    st.markdown("**Recommended next steps:**")
                    for advice in result["advice"]:
                        st.write(f"- {advice}")

                with st.expander("Technical details", expanded=False):
                    st.markdown("**External check status:**")
                    st.json(result["external_status"])
                    if result["domain_age"] is not None:
                        st.write(f"**Domain age:** {result['domain_age']} days")
                    if result["ssl_info"].get("valid") is not None:
                        st.write(f"**SSL valid:** {result['ssl_info']['valid']}")
                    if result["gsb_flag"] is True:
                        st.warning("Flagged by Google Safe Browsing")
                    elif result["gsb_flag"] is False:
                        st.info("Not flagged by Google Safe Browsing")
                    if result.get("vt_result"):
                        vt_result = result["vt_result"]
                        st.write(
                            "**VirusTotal:** "
                            f"{vt_result['malicious']} malicious, "
                            f"{vt_result['suspicious']} suspicious, "
                            f"{vt_result['harmless']} harmless"
                        )
                    st.markdown("**Model feature vector:**")
                    st.json(result["features"])
                    st.markdown("**Explainable feature set:**")
                    st.json(result["explainable_features"])
                render_feedback("URL", st.session_state["url_input"], result)

    with tab2:
        st.subheader("Email Scanner")
        st.caption(
            "Best results come from the full original email, including headers. "
            "Use your mail client's 'download original', 'view source', or "
            "'show original' option when available, then upload the .eml/.txt file "
            "or paste the full source here."
        )
        st.selectbox(
            "Demo email example",
            [""] + list(SAMPLE_EMAILS.keys()),
            key="selected_email_sample",
            on_change=load_email_sample,
        )
        st.file_uploader(
            "Upload .eml, .html, or .txt",
            type=["eml", "html", "htm", "txt"],
            key="uploaded_email",
            on_change=use_uploaded_email,
        )
        st.caption(
            "Selected samples and uploaded files are loaded automatically into the email editor."
        )
        st.text_area(
            "Paste email content here",
            key="email_text",
            height=250,
            placeholder="Example: Dear user, your account is at risk...",
        )
        if len(st.session_state["email_text"]) > 5000:
            st.warning("Large email content can take longer to analyze.")
        col1, col2 = st.columns([1, 1])
        with col1:
            if st.button("Analyze Email", key="analyze_email_button"):
                if not check_rate_limit("email_scan"):
                    st.stop()
                if not st.session_state["email_text"]:
                    st.warning("Please paste email content before analyzing.")
                else:
                    result = analyze_email(
                        st.session_state["email_text"],
                        enable_url_scoring=url_model_available(),
                        enable_email_model=enable_email_model,
                        sensitivity=sensitivity,
                    )
                    st.session_state["email_result"] = result
                    log_scan(
                        "Email",
                        st.session_state["email_text"][0:200],
                        result["label"],
                        result["confidence"],
                    )
        with col2:
            st.button("Clear", key="clear_email_button", on_click=clear_email_scan)

        result = st.session_state["email_result"]
        if result:
            render_verdict(result)
            render_risk_breakdown(result)
            if result["reasons"]:
                st.markdown("**Why this decision?**")
                for reason in result["reasons"]:
                    st.write(f"- {reason}")
            if result["advice"]:
                st.markdown("**Recommended next steps:**")
                for advice in result["advice"]:
                    st.write(f"- {advice}")
            if result.get("mismatched_links"):
                with st.expander("Mismatched HTML links", expanded=True):
                    st.dataframe(result["mismatched_links"])
            if result.get("header_analysis", {}).get("headers"):
                with st.expander("Email header analysis", expanded=False):
                    st.json(result["header_analysis"])
            if result["urls"]:
                st.markdown("**URLs found in email:**")
                for url_value, prediction, probability in result["urls"]:
                    icon = "[PHISHING]" if prediction == 1 else "[OK]"
                    if prediction is None:
                        icon = "[INFO]"
                    st.write(
                        f"{icon} `{url_value}` -> "
                        f"{probability:.1%} phishing probability"
                    )
            render_feedback("Email", st.session_state["email_text"][0:200], result)

    with tab3:
        st.subheader("Scan History")
        st.write(
            "Scan history and feedback history are stored separately. "
            "Use the feedback panels after each scan to enter comments."
        )
        df = get_scan_history()
        if df.empty:
            st.info("No scans yet. Analyze a URL or email to populate history.")
        else:
            st.dataframe(df)
            csv = df.to_csv(index=False)
            st.download_button(
                "Export history as CSV",
                csv,
                file_name="scan_history.csv",
                mime="text/csv",
            )
            if st.button("Clear scan history", key="clear_scan_history_button"):
                clear_scan_history()
                st.rerun()
        feedback_df = get_feedback_history()
        with st.expander("Feedback history", expanded=False):
            if feedback_df.empty:
                st.info("No feedback saved yet.")
            else:
                st.dataframe(feedback_df)

    st.caption(
        "PhishGuard AI | URL ML + DistilBERT Email + WHOIS/SSL + Reputation | "
        "Always verify manually."
    )


if __name__ == "__main__":
    main()
