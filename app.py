# app.py
# GenAI Cyber Shield Firewall - Stable, full features: detection, redaction, charts, downloads
import io
import os
import re
import math
import streamlit as st
import pandas as pd
import pdfplumber
from docx import Document
from faker import Faker
import plotly.express as px
from typing import List, Dict, Tuple

# -------------------------
# Page config
# -------------------------
st.set_page_config(page_title="GenAI Cyber Shield Firewall",
                   page_icon="🛡️", layout="wide")
fake = Faker()

# -------------------------
# Simple CSS theme (navy + teal)
# -------------------------
st.markdown("""
<style>
:root{
  --navy:#0A192F;
  --slate:#F8FAFC;
  --teal:#00BFA6;
  --muted:#475569;
  --card:#FFFFFF;
  --text-dark:#071431;
}
body { background: linear-gradient(180deg,var(--navy), #071a2e); color: #E6EEF8; font-family: Inter, sans-serif; }
.header { background: linear-gradient(90deg,#071431,#0A2540); padding:16px; border-radius:10px; margin-bottom:12px; }
.header h1 { font-family: 'Space Grotesk', sans-serif; color: #fff; margin:0; font-size:30px; }
.header p { color: #FFD166; margin:0; }
section[data-testid="stSidebar"] { background: #F8FAFC; color: var(--text-dark); }
.side .stRadio > label { color: var(--text-dark); }
.card-light { background: #FFFFFF; color: var(--text-dark); padding:12px; border-radius:10px; box-shadow: 0 4px 14px rgba(2,6,23,0.45); }
.small-muted { color: #94A3B8; font-size:13px; }
.entity-pill { padding:8px;border-radius:8px;color:#fff;display:inline-block;margin:4px 6px; }
.download-btn > button { background: #00BFA6 !important; color: #012028 !important; font-weight:600; }
</style>
""", unsafe_allow_html=True)

# -------------------------
# Header
# -------------------------
st.markdown("""
<div class="header">
  <div style="display:flex;justify-content:space-between;align-items:center">
    <div>
      <h1>🛡️ GenAI Cyber Shield Firewall</h1>
      <p>Detect, redact, and protect before it leaks.</p>
    </div>
    <div style="text-align:right">
      <div class="small-muted">Modern · Trustworthy · Friendly</div>
    </div>
  </div>
</div>
""", unsafe_allow_html=True)

# -------------------------
# Sidebar navigation
# -------------------------
st.sidebar.title("Modules")
menu = st.sidebar.radio("", ["Memory Firewall", "Document Redactor", "Data Breach Checker", "Attack Simulation"])
st.sidebar.markdown("---")
st.sidebar.markdown("**Tips**")
st.sidebar.markdown("- Upload .txt / .pdf / .docx / .xlsx\n- Redaction supports emails, phones, CNIC/SSN, salary, IDs\n- Module 2 outputs downloadable redacted files")

# -------------------------
# Breach CSV (optional)
# -------------------------
BREACH_PATH = "./breach_emails.csv"
breach_emails = set()
if os.path.exists(BREACH_PATH):
    try:
        df_b = pd.read_csv(BREACH_PATH, dtype=str)
        if 'email' in df_b.columns:
            breach_emails = set(df_b['email'].str.lower().astype(str).values)
    except Exception:
        breach_emails = set()

def check_email_local(email: str) -> bool:
    return email.lower() in breach_emails

# -------------------------
# Regex detectors
# -------------------------
EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[A-Za-z]{2,}")
PHONE_RE = re.compile(r"(?:\+?\d{1,3}[-.\s]?)?(?:\(?\d{2,4}\)?[-.\s]?){1,3}\d{3,4}")
SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")  # US SSN
CNIC_RE = re.compile(r"\b\d{5}-\d{7}-\d\b")   # Pakistan CNIC common format
SALARY_RE = re.compile(r"\b(?:Rs\.?|USD|US\$|\$)?\s?\d{1,3}(?:[,\d]{0,})\s?(?:k|K|L|l|crore)?\b")
ID_RE = re.compile(r"\b(?:ID|Passport|EmpID|Employee ID)[:\s]?[A-Za-z0-9-/]{3,}\b", re.IGNORECASE)

def regex_detect(text: str) -> List[Dict]:
    hits = []
    for m in EMAIL_RE.finditer(text):
        hits.append({"word": m.group(), "entity_group": "EMAIL"})
    for m in CNIC_RE.finditer(text):
        hits.append({"word": m.group(), "entity_group": "CNIC"})
    for m in SSN_RE.finditer(text):
        hits.append({"word": m.group(), "entity_group": "SSN"})
    for m in PHONE_RE.finditer(text):
        digits = re.sub(r"\D", "", m.group())
        if 7 <= len(digits) <= 15:
            hits.append({"word": m.group(), "entity_group": "PHONE"})
    for m in SALARY_RE.finditer(text):
        # filter small numbers that are not salary-like by length (optional)
        if len(re.sub(r"\D", "", m.group())) >= 3:
            hits.append({"word": m.group().strip(), "entity_group": "SALARY"})
    for m in ID_RE.finditer(text):
        hits.append({"word": m.group().strip(), "entity_group": "ID"})
    return hits

# -------------------------
# Extraction helpers
# -------------------------
def extract_text(uploaded_file) -> str:
    name = getattr(uploaded_file, "name", "")
    try:
        if name.lower().endswith(".txt"):
            return uploaded_file.read().decode(errors="ignore")
        if name.lower().endswith(".pdf"):
            text = ""
            with pdfplumber.open(uploaded_file) as pdf:
                for p in pdf.pages:
                    t = p.extract_text()
                    if t:
                        text += t + "\n"
            return text
        if name.lower().endswith(".docx"):
            doc = Document(uploaded_file)
            return "\n".join([p.text for p in doc.paragraphs])
        if name.lower().endswith(".xlsx") or name.lower().endswith(".xls"):
            df = pd.read_excel(uploaded_file, dtype=str)
            return df.fillna("").to_string(index=False)
    except Exception:
        return ""
    return ""

# -------------------------
# Analyze & redaction helpers
# -------------------------
def analyze_text(text: str) -> Tuple[List[Dict], Dict[str,int], float]:
    if not text:
        return [], {}, 0.0
    regex_hits = regex_detect(text)
    # dedupe by lower(word)+type
    seen = set()
    uniq = []
    for h in regex_hits:
        key = (h['word'].lower(), h['entity_group'])
        if key not in seen:
            uniq.append(h); seen.add(key)
    total_words = max(len(text.split()), 1)
    sensitive_count = len(uniq)
    percent = (sensitive_count / total_words) * 100
    types = {}
    for u in uniq:
        t = u['entity_group']
        types[t] = types.get(t, 0) + 1
    return uniq, types, percent

def redact_text(text: str, entities: List[Dict]) -> str:
    # sort longest first to avoid partial replacements
    words = sorted({e['word'] for e in entities if e.get('word')}, key=lambda s: -len(s))
    out = text
    for w in words:
        if not w:
            continue
        try:
            pattern = re.compile(re.escape(w), flags=re.IGNORECASE)
            out = pattern.sub("[REDACTED]", out)
        except Exception:
            out = out.replace(w, "[REDACTED]")
    return out

def redact_dataframe(df: pd.DataFrame, entities: List[Dict]) -> pd.DataFrame:
    # replace occurrences in string cells
    redacted = df.copy()
    words = sorted({e['word'] for e in entities if e.get('word')}, key=lambda s: -len(s))
    for col in redacted.columns:
        redacted[col] = redacted[col].astype(str).apply(lambda cell: _replace_in_cell(cell, words))
    return redacted

def _replace_in_cell(cell: str, words: List[str]) -> str:
    out = cell
    for w in words:
        if not w: continue
        try:
            out = re.sub(re.escape(w), "[REDACTED]", out, flags=re.IGNORECASE)
        except Exception:
            out = out.replace(w, "[REDACTED]")
    return out

def create_docx_bytes(text: str) -> bytes:
    doc = Document()
    for line in text.splitlines():
        doc.add_paragraph(line)
    bio = io.BytesIO()
    doc.save(bio)
    bio.seek(0)
    return bio.read()

def create_excel_bytes(df: pd.DataFrame) -> bytes:
    bio = io.BytesIO()
    with pd.ExcelWriter(bio, engine="openpyxl") as writer:
        df.to_excel(writer, index=False)
    bio.seek(0)
    return bio.read()

# -------------------------
# UI helpers: colored pills & charts
# -------------------------
ENTITY_COLORS = {
    "EMAIL": "#00BFA6",
    "PHONE": "#F6C85F",
    "CNIC": "#FF6692",
    "SSN": "#19D3F3",
    "SALARY": "#6366F1",
    "ID": "#B6E880",
    "MISC": "#AB63FA",
}

def show_entity_pills(types: Dict[str,int]):
    if not types:
        st.info("No sensitive entities detected.")
        return
    cols = st.columns(min(len(types), 4))
    i = 0
    for k, v in types.items():
        color = ENTITY_COLORS.get(k, "#666")
        with cols[i % len(cols)]:
            st.markdown(f"<div class='entity-pill' style='background:{color}'><strong>{k}</strong><div style='font-size:14px'>{v} found</div></div>", unsafe_allow_html=True)
        i += 1

def show_pie_chart(types: Dict[str,int], percent_sensitive: float):
    # sensitive vs normal
    sensitive = sum(types.values())
    normal = max(1, 100 - int(math.ceil(percent_sensitive)))  # for visual
    fig1 = px.pie(values=[sensitive, normal], names=["Sensitive","Normal"],
                  color_discrete_sequence=["#FF6B6B","#00CFC1"])
    st.plotly_chart(fig1, use_container_width=True)
    # breakdown
    if types:
        labels = list(types.keys())
        vals = [types[k] for k in labels]
        colors = [ENTITY_COLORS.get(k, "#888") for k in labels]
        fig2 = px.bar(x=labels, y=vals, color=labels, color_discrete_sequence=colors)
        fig2.update_layout(showlegend=False, xaxis_title="", yaxis_title="Count")
        st.plotly_chart(fig2, use_container_width=True)

# -------------------------
# MODULE: Memory Firewall
# -------------------------
if menu == "Memory Firewall":
    st.header("Memory Firewall 🔍")
    st.markdown("Upload file or paste text. The detector will find emails, phones, CNIC/SSN, salaries and IDs.")
    uploaded = st.file_uploader("Upload (.txt, .pdf, .docx, .xlsx) — or leave empty and paste text", type=["txt","pdf","docx","xlsx"])
    text_area = st.text_area("Or paste text here", height=150)
    analyze_btn = st.button("Analyze")

    if analyze_btn:
        text = ""
        if uploaded:
            text = extract_text(uploaded)
        else:
            text = text_area or ""
        if not text.strip():
            st.warning("No text to analyze — upload a file or paste text.")
        else:
            entities, types, percent = analyze_text(text)
            # traffic light
            if percent == 0:
                st.success("🟢 Status: Safe — no sensitive items detected.")
            elif percent < 20:
                st.warning("🟡 Status: Warning — some sensitive items detected.")
            else:
                st.error("🔴 Status: Block — many sensitive items detected.")
            st.write(f"**Sensitive proportion (estimated):** {percent:.2f}%")
            show_entity_pills(types)
            show_pie_chart(types, percent)
            st.markdown("**Detected examples (first 40):**")
            for e in entities[:40]:
                st.write(f"- `{e['entity_group']}` → `{e['word']}`")
            st.markdown("**Suggested anonymized (redacted) version:**")
            redacted = redact_text(text, entities)
            st.code(redacted)
            # suggestion box
            st.markdown("**Suggestions:**")
            sug = []
            if "SALARY" in types:
                sug.append("- Consider removing salary fields or replace with ranges (e.g., 50k-60k).")
            if "EMAIL" in types:
                sug.append("- Replace emails with role-based emails (e.g., hr@company.com).")
            if "PHONE" in types or "CNIC" in types or "SSN" in types:
                sug.append("- Remove direct identifiers or tokenise them before sharing.")
            if not sug:
                st.markdown("<div class='card-light'>No special suggestions — looks good.</div>", unsafe_allow_html=True)
            else:
                for s in sug:
                    st.markdown(f"- {s}")

# -------------------------
# MODULE: Document Redactor
# -------------------------
elif menu == "Document Redactor":
    st.header("Document Redactor ✏️")
    st.markdown("Upload a file (PDF, Word, Excel, TXT). The app will detect and provide downloadable redacted files.")
    uploaded = st.file_uploader("Upload file", type=["txt","pdf","docx","xlsx"])
    redact_btn = st.button("Redact & Download")
    if redact_btn:
        if not uploaded:
            st.warning("Please upload a file to redact.")
        else:
            text = extract_text(uploaded)
            if not text.strip():
                st.error("Could not extract text from the file.")
            else:
                entities, types, percent = analyze_text(text)
                redacted_text = redact_text(text, entities)
                st.write(f"Status: {'Safe' if percent==0 else ('Warning' if percent<20 else 'Block')}")
                show_entity_pills(types)
                # Preview redacted
                st.markdown("**Redacted preview:**")
                st.code(redacted_text)
                # Provide downloads:
                # 1) plain text
                st.download_button("Download redacted (.txt)", redacted_text, file_name="redacted.txt", key="dl_txt", help="Redacted text file")
                # 2) docx
                try:
                    bio_docx = io.BytesIO()
                    doc = Document()
                    for line in redacted_text.splitlines():
                        doc.add_paragraph(line)
                    doc.save(bio_docx)
                    bio_docx.seek(0)
                    st.download_button("Download redacted (.docx)", bio_docx, file_name="redacted.docx", key="dl_docx")
                except Exception:
                    st.info("DOCX download not available.")
                # 3) if original was excel, produce redacted excel
                name = getattr(uploaded, "name", "").lower()
                if name.endswith(".xlsx") or name.endswith(".xls"):
                    try:
                        df = pd.read_excel(uploaded, dtype=str)
                        df_red = redact_dataframe(df, entities)
                        bio_excel = io.BytesIO()
                        with pd.ExcelWriter(bio_excel, engine="openpyxl") as writer:
                            df_red.to_excel(writer, index=False)
                        bio_excel.seek(0)
                        st.download_button("Download redacted (.xlsx)", bio_excel, file_name="redacted.xlsx", key="dl_xlsx")
                    except Exception:
                        st.info("Excel redaction/download not available.")
                st.success("Redaction complete — downloads ready.")

# -------------------------
# MODULE: Data Breach Checker
# -------------------------
elif menu == "Data Breach Checker":
    st.header("Data Breach Checker ⚠️")
    st.markdown("Checks email(s) against the local breach CSV (breach_emails.csv). You can also upload a CSV/XLSX with an 'email' column.")
    col1, col2 = st.columns([2,1])
    with col1:
        email = st.text_input("Enter single email")
        if st.button("Check email"):
            if not email.strip():
                st.warning("Enter an email.")
            else:
                found = check_email_local(email.strip())
                if found:
                    st.error("⚠️ Email found in breach dataset.")
                else:
                    st.success("✅ Not found in local breach dataset.")
    with col2:
        uploaded = st.file_uploader("Upload CSV/XLSX with 'email' column to batch-check", type=["csv","xlsx"])
        if uploaded:
            try:
                if getattr(uploaded, "name", "").lower().endswith(".csv"):
                    df = pd.read_csv(uploaded, dtype=str)
                else:
                    df = pd.read_excel(uploaded, dtype=str)
                if 'email' not in df.columns:
                    st.error("File must have 'email' column.")
                else:
                    df['found'] = df['email'].astype(str).str.lower().apply(lambda e: e in breach_emails)
                    cnt = int(df['found'].sum())
                    st.write(f"Found {cnt} breached out of {len(df)}")
                    fig = px.pie(values=[cnt, len(df)-cnt], names=["Breached","Safe"], color_discrete_sequence=["#FF6B6B","#00CFC1"])
                    st.plotly_chart(fig)
                    st.dataframe(df.head(200))
            except Exception as e:
                st.error("Could not read file: " + str(e))

# -------------------------
# MODULE: Attack Simulation
# -------------------------
elif menu == "Attack Simulation":
    st.header("Attack Simulation 🎯")
    st.markdown("Generate fake samples or upload a file to simulate an attack/leak.")
    if st.button("Generate fake sample"):
        fake_doc = f"Name: {fake.name()}\\nEmail: {fake.email()}\\nPhone: {fake.phone_number()}\\nCNIC: {fake.random_number(digits=5)}-{fake.random_number(digits=7)}-{fake.random_number(digits=1)}\\nSalary: {fake.random_int(30000,150000)}"
        st.markdown("**Fake Document:**")
        st.code(fake_doc)
        ents, types, pct = analyze_text(fake_doc)
        st.write(f"Detected {sum(types.values())} sensitive items — {pct:.2f}%")
        show_entity_pills(types)
        # charts
        show_pie_chart(types, pct)
        st.markdown("**Redacted:**")
        st.code(redact_text(fake_doc, ents))
        st.success("Simulation complete.")

# Footer
st.markdown("---")
st.caption("GenAI Cyber Shield Firewall — demo. For production, validate models and privacy.")
