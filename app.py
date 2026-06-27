import json
import html
import hashlib
import hmac
from pathlib import Path
from datetime import datetime, timezone

import pandas as pd
import streamlit as st
import gspread
from google.oauth2.service_account import Credentials


APP_DIR = Path(__file__).resolve().parent
AUDIT_ROOT = APP_DIR

CASES_PATH = AUDIT_ROOT / "audit_cases.jsonl"
ASSIGNMENTS_PATH = AUDIT_ROOT / "reviewer_assignments.csv"
DB_PATH = APP_DIR / "audit_reviews.sqlite"
EXPORT_DIR = APP_DIR / "exports"
EXPORT_DIR.mkdir(parents=True, exist_ok=True)

REVIEW_COLUMNS = [
    "audit_id",
    "reviewer_id",
    "audit_type",
    "function_count",
    "submitted_at",
    "vulnerable_label_decision",
    "fixed_counterpart_decision",
    "pair_validity_decision",
    "function_level_sufficiency",
    "cwe_confirmation",
    "reviewer_confidence",
    "final_decision",
    "error_category",
    "reviewer_notes",
]


REVIEWERS = ["reviewer_1", "reviewer_2", "reviewer_3", "admin"]

VULNERABLE_LABEL_OPTIONS = ["Correct", "Incorrect", "Unclear", "Context-dependent", "Not applicable"]
FIXED_LABEL_OPTIONS = ["Target-fixed", "Partially fixed", "Not fixed", "Unclear", "Not applicable"]
PAIR_VALIDITY_OPTIONS = ["Valid pair", "Invalid pair", "Context-dependent", "Unclear", "Not applicable"]
FUNCTION_LEVEL_OPTIONS = ["Yes", "Needs file context", "Needs project context", "Not suitable", "Unclear"]
CWE_OPTIONS = ["Confirmed", "Corrected", "Multi-CWE", "Unknown", "Not applicable"]
CONFIDENCE_OPTIONS = ["High", "Medium", "Low"]
FINAL_DECISION_OPTIONS = ["Accept", "Reject", "Adjudicate"]
ERROR_CATEGORY_OPTIONS = [
    "None",
    "Wrong function",
    "Collateral change",
    "Refactor-only / formatting-only",
    "Context-dependent vulnerability",
    "Multi-function vulnerability",
    "Incomplete extraction",
    "Ambiguous CVE-to-function link",
    "Incorrect fixed counterpart",
    "CWE mismatch",
    "Unclear evidence",
]


st.set_page_config(
    page_title="IntrinsicVul Audit Portal",
    page_icon="🛠️",
    layout="wide",
    initial_sidebar_state="expanded",
)


def inject_css():
    st.markdown(
        """
        <style>
        :root {
            --bg: #0b0e14;
            --panel: #12151c;
            --panel-2: #161a23;
            --border: #232833;
            --border-soft: #1b1f29;
            --text: #e6e8eb;
            --muted: #8b93a3;
            --muted-2: #5d6576;
            --accent: #5b8def;
            --accent-soft: rgba(91, 141, 239, 0.12);
            --green: #3fb866;
            --green-soft: rgba(63, 184, 102, 0.12);
            --amber: #d6a32c;
            --amber-soft: rgba(214, 163, 44, 0.12);
            --red: #e0594f;
            --red-soft: rgba(224, 89, 79, 0.12);
            --purple: #9b7fe0;
            --purple-soft: rgba(155, 127, 224, 0.12);
            --radius: 10px;
        }

        html, body, [class*="css"] {
            font-family: "Segoe UI", Inter, ui-sans-serif, system-ui, -apple-system, sans-serif;
        }

        .stApp {
            background: var(--bg);
        }

        section[data-testid="stSidebar"] {
            background: var(--panel);
            border-right: 1px solid var(--border-soft);
        }

        .block-container {
            padding-top: 1.6rem;
            padding-bottom: 3rem;
            max-width: 1560px;
        }

        /* ---- Top status bar (replaces oversized hero) ---- */
        .topbar {
            display: flex;
            align-items: center;
            justify-content: space-between;
            padding: 0.9rem 1.2rem;
            border: 1px solid var(--border-soft);
            border-radius: var(--radius);
            background: var(--panel);
            margin-bottom: 1.1rem;
        }

        .topbar-left {
            display: flex;
            align-items: baseline;
            gap: 0.65rem;
        }

        .topbar-title {
            font-size: 1.18rem;
            font-weight: 650;
            letter-spacing: -0.01em;
            color: var(--text);
            margin: 0;
        }

        .topbar-sub {
            color: var(--muted);
            font-size: 0.86rem;
        }

        .chip-row {
            display: flex;
            gap: 0.5rem;
            flex-wrap: wrap;
        }

        .chip {
            display: inline-flex;
            align-items: center;
            gap: 0.3rem;
            padding: 0.3rem 0.6rem;
            border-radius: 6px;
            border: 1px solid var(--border-soft);
            background: var(--panel-2);
            color: var(--muted);
            font-size: 0.74rem;
            font-weight: 550;
            letter-spacing: 0.01em;
        }

        .chip b {
            color: var(--text);
            font-weight: 650;
        }

        /* ---- Metric cards: flat, grid-aligned ---- */
        .metric-card {
            padding: 0.9rem 1rem;
            border-radius: var(--radius);
            border: 1px solid var(--border-soft);
            background: var(--panel);
            border-left: 3px solid var(--border);
        }

        .metric-card.accent-blue   { border-left-color: var(--accent); }
        .metric-card.accent-green  { border-left-color: var(--green); }
        .metric-card.accent-amber  { border-left-color: var(--amber); }
        .metric-card.accent-red    { border-left-color: var(--red); }
        .metric-card.accent-purple { border-left-color: var(--purple); }

        .metric-label {
            color: var(--muted-2);
            font-size: 0.72rem;
            font-weight: 650;
            text-transform: uppercase;
            letter-spacing: 0.05em;
            margin-bottom: 0.3rem;
        }

        .metric-value {
            color: var(--text);
            font-size: 1.65rem;
            font-weight: 650;
            letter-spacing: -0.02em;
            line-height: 1.1;
            margin-bottom: 0.18rem;
        }

        .metric-foot {
            color: var(--muted);
            font-size: 0.76rem;
        }

        /* ---- General panels ---- */
        .soft-card {
            padding: 0.85rem 1rem;
            border-radius: var(--radius);
            border: 1px solid var(--border-soft);
            background: var(--panel);
            margin-bottom: 0.9rem;
        }

        .section-title {
            font-size: 1.0rem;
            font-weight: 650;
            letter-spacing: -0.005em;
            color: var(--text);
            margin: 1.3rem 0 0.5rem 0;
            padding-bottom: 0.4rem;
            border-bottom: 1px solid var(--border-soft);
        }

        .badge {
            display: inline-flex;
            padding: 0.2rem 0.55rem;
            border-radius: 5px;
            font-size: 0.72rem;
            font-weight: 650;
            border: 1px solid var(--border-soft);
            letter-spacing: 0.01em;
        }

        .badge-green  { color: var(--green);  background: var(--green-soft);  border-color: rgba(63,184,102,0.28); }
        .badge-blue   { color: var(--accent); background: var(--accent-soft); border-color: rgba(91,141,239,0.28); }
        .badge-amber  { color: var(--amber);  background: var(--amber-soft);  border-color: rgba(214,163,44,0.28); }
        .badge-red    { color: var(--red);    background: var(--red-soft);    border-color: rgba(224,89,79,0.28); }
        .badge-purple { color: var(--purple); background: var(--purple-soft); border-color: rgba(155,127,224,0.28); }

        div[data-testid="stDataFrame"] {
            border-radius: 8px;
            overflow: hidden;
            border: 1px solid var(--border-soft);
        }

        div[data-testid="stCodeBlock"] {
            border-radius: 8px;
            border: 1px solid var(--border-soft);
            overflow: hidden;
        }

        .stButton > button {
            border-radius: 6px;
            border: 1px solid var(--border);
            background: var(--accent);
            color: #0b0e14;
            font-weight: 650;
            padding: 0.42rem 1.05rem;
            box-shadow: none;
        }

        .stButton > button:hover {
            border-color: var(--accent);
            filter: brightness(1.08);
        }

        div[data-testid="stSelectbox"] label,
        div[data-testid="stTextArea"] label,
        div[data-testid="stTextInput"] label {
            font-weight: 600;
            color: var(--muted);
            font-size: 0.84rem;
        }

        hr {
            border-color: var(--border-soft);
        }

        .footer-note {
            color: var(--muted-2);
            font-size: 0.74rem;
            margin-top: 2rem;
        }

        .stTabs [data-baseweb="tab-list"] {
            border-bottom: 1px solid var(--border-soft);
            gap: 1.4rem;
        }

        .stTabs [data-baseweb="tab"] {
            color: var(--muted);
            font-weight: 600;
            font-size: 0.88rem;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


inject_css()


def hash_password(password):
    return hashlib.sha256(str(password).encode("utf-8")).hexdigest()


def get_auth_config():
    try:
        return dict(st.secrets["auth"])
    except Exception:
        return {}


def require_login():
    if st.session_state.get("authenticated", False):
        return st.session_state.get("reviewer_id", "")

    st.markdown(
        """
        <div class="topbar">
            <div class="topbar-left">
                <div class="topbar-title">IntrinsicVul-C/C++ Audit Login</div>
                <div class="topbar-sub">Enter your assigned reviewer ID and password.</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    with st.form("login_form"):
        reviewer_id = st.selectbox("Reviewer ID", REVIEWERS)
        password = st.text_input("Password", type="password")
        submitted = st.form_submit_button("Login")

    if submitted:
        auth = get_auth_config()
        expected_hash = str(auth.get(reviewer_id, "")).strip()
        supplied_hash = hash_password(password)

        if expected_hash and hmac.compare_digest(expected_hash, supplied_hash):
            st.session_state["authenticated"] = True
            st.session_state["reviewer_id"] = reviewer_id
            st.success("Login successful.")
            st.rerun()
        else:
            st.error("Invalid reviewer ID or password.")

    st.stop()


def logout_button():
    if st.sidebar.button("Logout"):
        st.session_state.clear()
        st.rerun()



def open_audit_spreadsheet():
    scopes = [
        "https://www.googleapis.com/auth/spreadsheets",
        "https://www.googleapis.com/auth/drive",
    ]

    try:
        gs = st.secrets["google_sheets"]
        spreadsheet_id = str(gs["spreadsheet_id"]).strip()
        service_account_json = str(gs["service_account_json"])
    except Exception as e:
        st.error("Google Sheets secrets are missing. Add [google_sheets] to Streamlit secrets.")
        st.exception(e)
        st.stop()

    try:
        info = json.loads(service_account_json)
        creds = Credentials.from_service_account_info(info, scopes=scopes)
        client = gspread.authorize(creds)
        return client.open_by_key(spreadsheet_id)
    except Exception as e:
        st.error("Could not connect to Google Sheets. Check API enablement, service account JSON, spreadsheet ID, and sheet sharing.")
        st.exception(e)
        st.stop()

def connect_db():
    scopes = [
        "https://www.googleapis.com/auth/spreadsheets",
        "https://www.googleapis.com/auth/drive",
    ]

    try:
        gs = st.secrets["google_sheets"]
        spreadsheet_id = str(gs["spreadsheet_id"]).strip()
        service_account_json = str(gs["service_account_json"])
    except Exception as e:
        st.error("Google Sheets secrets are missing. Add [google_sheets] to Streamlit secrets.")
        st.exception(e)
        st.stop()

    try:
        info = json.loads(service_account_json)
        creds = Credentials.from_service_account_info(info, scopes=scopes)
        client = gspread.authorize(creds)
        spreadsheet = client.open_by_key(spreadsheet_id)
    except Exception as e:
        st.error("Could not connect to Google Sheets. Check API enablement, service account JSON, spreadsheet ID, and sheet sharing.")
        st.exception(e)
        st.stop()

    try:
        ws = spreadsheet.worksheet("reviews")
    except gspread.WorksheetNotFound:
        ws = spreadsheet.add_worksheet(title="reviews", rows=5000, cols=len(REVIEW_COLUMNS) + 5)

    values = ws.get_all_values()
    if not values:
        ws.append_row(REVIEW_COLUMNS, value_input_option="RAW")
    elif values[0] != REVIEW_COLUMNS:
        ws.update("A1", [REVIEW_COLUMNS])

    return ws

def get_reviews_df(conn):
    ws = conn
    records = ws.get_all_records()

    if not records:
        return pd.DataFrame(columns=REVIEW_COLUMNS)

    df = pd.DataFrame(records)

    for col in REVIEW_COLUMNS:
        if col not in df.columns:
            df[col] = ""

    df = df[REVIEW_COLUMNS].copy()

    if len(df):
        df["function_count"] = pd.to_numeric(df["function_count"], errors="coerce").fillna(0).astype(int)

    return df

def save_review(conn, row):
    ws = conn

    clean_row = []
    for col in REVIEW_COLUMNS:
        value = row.get(col, "")
        if value is None:
            value = ""
        clean_row.append(str(value))

    values = ws.get_all_values()

    target_row = None
    for idx, existing in enumerate(values[1:], start=2):
        existing_audit_id = existing[0] if len(existing) > 0 else ""
        existing_reviewer_id = existing[1] if len(existing) > 1 else ""

        if existing_audit_id == str(row.get("audit_id", "")) and existing_reviewer_id == str(row.get("reviewer_id", "")):
            target_row = idx
            break

    if target_row:
        ws.update(f"A{target_row}", [clean_row], value_input_option="RAW")
    else:
        ws.append_row(clean_row, value_input_option="RAW")

def esc(x):
    return html.escape(str(x if x is not None else ""))


def metric_card(label, value, foot="", badge=None, color="blue"):
    badge_html = ""
    if badge:
        badge_html = f'<span class="badge badge-{color}">{esc(badge)}</span>'
    st.markdown(
        f"""
        <div class="metric-card accent-{color}">
            <div class="metric-label">{esc(label)}</div>
            <div class="metric-value">{esc(value)}</div>
            <div class="metric-foot">{esc(foot)} {badge_html}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def topbar(title, subtitle, chips=None):
    chips = chips or []
    chip_html = "".join(
        [f'<span class="chip">{esc(c)}</span>' for c in chips]
    )
    st.markdown(
        f"""
        <div class="topbar">
            <div class="topbar-left">
                <div class="topbar-title">{esc(title)}</div>
                <div class="topbar-sub">{esc(subtitle)}</div>
            </div>
        </div>
        <div class="chip-row" style="margin: 0.7rem 0 1.1rem 0;">{chip_html}</div>
        """,
        unsafe_allow_html=True,
    )


def section(title):
    st.markdown(f'<div class="section-title">{esc(title)}</div>', unsafe_allow_html=True)


def case_map(cases):
    return {c["audit_id"]: c for c in cases}


def get_existing_review(reviews, audit_id, reviewer_id):
    if reviews.empty:
        return {}
    m = reviews[(reviews["audit_id"] == audit_id) & (reviews["reviewer_id"] == reviewer_id)]
    if len(m) == 0:
        return {}
    return m.iloc[0].to_dict()


def assigned_for_reviewer(assignments, reviewer_id):
    return assignments[assignments["reviewer_id"] == reviewer_id].copy()


def completed_ids_for_reviewer(reviews, reviewer_id):
    if reviews.empty:
        return set()
    return set(reviews[reviews["reviewer_id"] == reviewer_id]["audit_id"].tolist())


def reviewer_progress(assignments, reviews, reviewer_id):
    assigned = assigned_for_reviewer(assignments, reviewer_id)
    done_ids = completed_ids_for_reviewer(reviews, reviewer_id)

    done = assigned[assigned["audit_id"].isin(done_ids)].copy()
    remaining = assigned[~assigned["audit_id"].isin(done_ids)].copy()

    assigned_cases = len(assigned)
    done_cases = len(done)
    remaining_cases = len(remaining)

    assigned_functions = int(assigned["function_count"].sum()) if assigned_cases else 0
    done_functions = int(done["function_count"].sum()) if done_cases else 0
    remaining_functions = int(remaining["function_count"].sum()) if remaining_cases else 0

    progress_percent = round((done_cases / assigned_cases) * 100, 2) if assigned_cases else 0

    return {
        "reviewer_id": reviewer_id,
        "assigned_cases": assigned_cases,
        "done_cases": done_cases,
        "remaining_cases": remaining_cases,
        "assigned_functions": assigned_functions,
        "done_functions": done_functions,
        "remaining_functions": remaining_functions,
        "progress_percent": progress_percent,
    }


def all_reviewer_progress(assignments, reviews):
    return pd.DataFrame([reviewer_progress(assignments, reviews, r) for r in ["reviewer_1", "reviewer_2", "reviewer_3"]])


def case_completion_status(assignments, reviews):
    assigned_counts = assignments.groupby("audit_id")["reviewer_id"].count().to_dict()
    submitted_counts = {} if reviews.empty else reviews.groupby("audit_id")["reviewer_id"].count().to_dict()

    rows = []
    for audit_id, required in assigned_counts.items():
        submitted = submitted_counts.get(audit_id, 0)
        if submitted == 0:
            status = "not_started"
        elif submitted < required:
            status = "waiting_second_reviewer"
        else:
            status = "complete"
        rows.append({"audit_id": audit_id, "required_reviews": required, "submitted_reviews": submitted, "status": status})
    return pd.DataFrame(rows)


def disagreement_cases(reviews):
    columns = [
        "audit_id", "num_reviews", "final_decisions", "vulnerable_label_decisions",
        "fixed_counterpart_decisions", "pair_validity_decisions"
    ]
    if reviews.empty:
        return pd.DataFrame(columns=columns)

    rows = []
    for audit_id, g in reviews.groupby("audit_id"):
        if len(g) < 2:
            continue

        final_set = set(g["final_decision"].dropna().astype(str).tolist())
        vuln_set = set(g["vulnerable_label_decision"].dropna().astype(str).tolist())
        fixed_set = set(g["fixed_counterpart_decision"].dropna().astype(str).tolist())
        pair_set = set(g["pair_validity_decision"].dropna().astype(str).tolist())

        needs_adjudication = (
            len(final_set) > 1
            or len(vuln_set) > 1
            or len(fixed_set) > 1
            or len(pair_set) > 1
            or "Adjudicate" in final_set
        )

        if needs_adjudication:
            rows.append(
                {
                    "audit_id": audit_id,
                    "num_reviews": len(g),
                    "final_decisions": "; ".join(sorted(final_set)),
                    "vulnerable_label_decisions": "; ".join(sorted(vuln_set)),
                    "fixed_counterpart_decisions": "; ".join(sorted(fixed_set)),
                    "pair_validity_decisions": "; ".join(sorted(pair_set)),
                }
            )
    return pd.DataFrame(rows, columns=columns)


def option_index(options, value, default):
    if value in options:
        return options.index(value)
    if default in options:
        return options.index(default)
    return 0


def short_hash(x):
    x = str(x or "")
    return x[:12] if x else ""


def render_metadata(case):
    cwe_ids = case.get("cwe_ids", "")
    if isinstance(cwe_ids, list):
        cwe_ids = ", ".join(cwe_ids)

    rows = [
        ("Audit ID", case.get("audit_id", "")),
        ("Audit type", case.get("audit_type", "")),
        ("Function count", case.get("function_count", "")),
        ("Split", case.get("split", "")),
        ("CVE ID", case.get("cve_id", "")),
        ("CWE IDs", cwe_ids),
        ("Primary CWE", case.get("primary_cwe", "")),
        ("Repository", case.get("repo_full_name", "")),
        ("File path", case.get("file_path", "")),
        ("Function name", case.get("function_name", "")),
        ("Label rule", case.get("label_rule", "")),
        ("Safe origin", case.get("safe_origin", "")),
        ("Fix commit", short_hash(case.get("fix_commit", ""))),
        ("Parent commit", short_hash(case.get("parent_commit", ""))),
        ("Extension", case.get("code_extension", "")),
    ]
    meta_df = pd.DataFrame(rows, columns=["Field", "Value"])
    meta_df["Field"] = meta_df["Field"].astype(str)
    meta_df["Value"] = meta_df["Value"].astype(str)
    st.dataframe(meta_df, hide_index=True, width="stretch")


def render_case(case):
    section(f"Case {case.get('audit_id')}")

    audit_type = case.get("audit_type", "")
    if audit_type == "pair":
        badge = '<span class="badge badge-blue">Pair audit</span>'
    elif audit_type == "targeted_qc_pair":
        badge = '<span class="badge badge-purple">Targeted QC</span>'
    else:
        badge = '<span class="badge badge-green">Unchanged safe</span>'

    st.markdown(
        f"""
        <div class="soft-card">
            {badge}
            <span style="margin-left:0.6rem;color:#c7cbd3;font-weight:600;">{esc(case.get("repo_full_name", ""))}</span>
            <div style="margin-top:0.45rem;color:#8b93a3;font-size:0.86rem;">
                {esc(case.get("file_path", ""))} :: <b style="color:#e6e8eb;">{esc(case.get("function_name", ""))}</b>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    render_metadata(case)

    with st.expander("Evidence context: CVE, commit, reference", expanded=False):
        st.markdown("**CVE description**")
        st.write(case.get("description", "") or "Not available")

        st.markdown("**Commit message**")
        st.write(case.get("commit_message", "") or "Not available")

        st.markdown("**Reference URL**")
        st.write(case.get("reference_url", "") or "Not available")

        st.markdown("**Reviewer hint**")
        st.info(case.get("reviewer_hint", ""))

    if audit_type in ["pair", "targeted_qc_pair"]:
        code_tab, side_tab = st.tabs(["Side-by-side code review", "Code lengths"])

        with code_tab:
            col1, col2 = st.columns(2)
            with col1:
                st.markdown("#### Pre-fix vulnerable function")
                st.caption(f"Lines: {case.get('vulnerable_code_line_count', '')}")
                st.code(case.get("vulnerable_code", ""), language="cpp")
            with col2:
                st.markdown("#### Post-fix fixed counterpart")
                st.caption(f"Lines: {case.get('fixed_code_line_count', '')}")
                st.code(case.get("fixed_code", ""), language="cpp")

        with side_tab:
            len_df = pd.DataFrame(
                [
                    {"side": "pre_fix_vulnerable", "line_count": case.get("vulnerable_code_line_count", 0)},
                    {"side": "post_fix_fixed", "line_count": case.get("fixed_code_line_count", 0)},
                ]
            )
            st.dataframe(len_df, hide_index=True, width="stretch")

    elif audit_type == "unchanged_safe":
        st.markdown("#### Unchanged same-commit safe function")
        st.caption(f"Lines: {case.get('safe_code_line_count', '')}")
        st.code(case.get("safe_code", ""), language="cpp")


def render_review_form(conn, reviews, case, reviewer_id):
    existing = get_existing_review(reviews, case["audit_id"], reviewer_id)

    section("Reviewer decision form")

    audit_type = case.get("audit_type", "")

    default_vuln = existing.get("vulnerable_label_decision", "Correct" if audit_type in ["pair", "targeted_qc_pair"] else "Not applicable")
    default_fixed = existing.get("fixed_counterpart_decision", "Target-fixed" if audit_type in ["pair", "targeted_qc_pair"] else "Not applicable")
    default_pair = existing.get("pair_validity_decision", "Valid pair" if audit_type in ["pair", "targeted_qc_pair"] else "Not applicable")

    with st.form(key=f"form_{case['audit_id']}_{reviewer_id}"):
        col1, col2, col3 = st.columns(3)

        with col1:
            vulnerable_label = st.selectbox(
                "Vulnerable function label",
                VULNERABLE_LABEL_OPTIONS,
                index=option_index(VULNERABLE_LABEL_OPTIONS, default_vuln, "Unclear"),
            )
            function_level = st.selectbox(
                "Function-level sufficiency",
                FUNCTION_LEVEL_OPTIONS,
                index=option_index(FUNCTION_LEVEL_OPTIONS, existing.get("function_level_sufficiency", "Unclear"), "Unclear"),
            )
            confidence = st.selectbox(
                "Reviewer confidence",
                CONFIDENCE_OPTIONS,
                index=option_index(CONFIDENCE_OPTIONS, existing.get("reviewer_confidence", "Medium"), "Medium"),
            )

        with col2:
            fixed_label = st.selectbox(
                "Fixed counterpart label",
                FIXED_LABEL_OPTIONS,
                index=option_index(FIXED_LABEL_OPTIONS, default_fixed, "Not applicable"),
            )
            cwe_confirmation = st.selectbox(
                "CWE confirmation",
                CWE_OPTIONS,
                index=option_index(CWE_OPTIONS, existing.get("cwe_confirmation", "Unknown"), "Unknown"),
            )
            final_decision = st.selectbox(
                "Final decision",
                FINAL_DECISION_OPTIONS,
                index=option_index(FINAL_DECISION_OPTIONS, existing.get("final_decision", "Adjudicate"), "Adjudicate"),
            )

        with col3:
            pair_validity = st.selectbox(
                "Pair validity",
                PAIR_VALIDITY_OPTIONS,
                index=option_index(PAIR_VALIDITY_OPTIONS, default_pair, "Not applicable"),
            )
            error_category = st.selectbox(
                "Error category",
                ERROR_CATEGORY_OPTIONS,
                index=option_index(ERROR_CATEGORY_OPTIONS, existing.get("error_category", "None"), "None"),
            )

        notes = st.text_area("Reviewer notes", value=existing.get("reviewer_notes", ""), height=150)
        submitted = st.form_submit_button("Submit / Update review")

    if submitted:
        row = {
            "audit_id": case["audit_id"],
            "reviewer_id": reviewer_id,
            "audit_type": case["audit_type"],
            "function_count": int(case["function_count"]),
            "submitted_at": datetime.now(timezone.utc).isoformat(),
            "vulnerable_label_decision": vulnerable_label,
            "fixed_counterpart_decision": fixed_label,
            "pair_validity_decision": pair_validity,
            "function_level_sufficiency": function_level,
            "cwe_confirmation": cwe_confirmation,
            "reviewer_confidence": confidence,
            "final_decision": final_decision,
            "error_category": error_category,
            "reviewer_notes": notes,
        }
        save_review(conn, row)
        st.success("Review saved successfully.")
        st.rerun()


def reviewer_page(conn, cases, assignments, reviews, reviewer_id):
    cmap = case_map(cases)
    progress = reviewer_progress(assignments, reviews, reviewer_id)

    topbar(
        "IntrinsicVul-C/C++ Manual Audit Portal",
        f"Reviewer workspace — {reviewer_id}",
        [
            f"Assigned: <b>{progress['assigned_cases']}</b>",
            f"Completed: <b>{progress['done_cases']}</b>",
            f"Remaining: <b>{progress['remaining_cases']}</b>",
            f"Progress: <b>{progress['progress_percent']}%</b>",
        ],
    )

    c1, c2, c3, c4 = st.columns(4)
    with c1:
        metric_card("Assigned cases", progress["assigned_cases"], "Total case assignments", "review queue", "blue")
    with c2:
        metric_card("Done cases", progress["done_cases"], "Submitted reviews", "saved", "green")
    with c3:
        metric_card("Remaining cases", progress["remaining_cases"], "Still pending", "to review", "amber")
    with c4:
        metric_card("Progress", f"{progress['progress_percent']}%", "Reviewer completion rate", "live", "purple")

    st.progress(progress["progress_percent"] / 100 if progress["assigned_cases"] else 0)

    f1, f2, f3 = st.columns(3)
    with f1:
        metric_card("Assigned functions", progress["assigned_functions"], "Function units assigned", "", "blue")
    with f2:
        metric_card("Reviewed functions", progress["done_functions"], "Function units reviewed", "", "green")
    with f3:
        metric_card("Remaining functions", progress["remaining_functions"], "Function units pending", "", "amber")

    tab_review, tab_completed = st.tabs(["Review unfinished cases", "Completed cases"])

    assigned = assigned_for_reviewer(assignments, reviewer_id)
    done_ids = completed_ids_for_reviewer(reviews, reviewer_id)
    remaining = assigned[~assigned["audit_id"].isin(done_ids)].copy()
    completed = assigned[assigned["audit_id"].isin(done_ids)].copy()

    with tab_review:
        if remaining.empty:
            st.success("All assigned cases are completed.")
            return

        section("Select next unfinished case")

        col1, col2 = st.columns([1, 2])
        with col1:
            case_type_filter = st.selectbox("Case type", ["all"] + sorted(remaining["audit_type"].unique().tolist()))
        with col2:
            audit_search = st.text_input("Search audit ID", value="", placeholder="Example: AUDIT_000120")

        filtered = remaining.copy()
        if case_type_filter != "all":
            filtered = filtered[filtered["audit_type"] == case_type_filter].copy()
        if audit_search.strip():
            filtered = filtered[filtered["audit_id"].str.contains(audit_search.strip(), case=False, na=False)].copy()

        if filtered.empty:
            st.warning("No matching unfinished case.")
            return

        selected_audit_id = st.selectbox("Select case", filtered["audit_id"].tolist(), index=0)
        case = cmap[selected_audit_id]

        render_case(case)
        render_review_form(conn, reviews, case, reviewer_id)

    with tab_completed:
        section("Completed by you")
        st.dataframe(completed, hide_index=True, width="stretch")
        if not reviews.empty:
            my_reviews = reviews[reviews["reviewer_id"] == reviewer_id].copy()
            section("Your submitted reviews")
            st.dataframe(my_reviews, hide_index=True, width="stretch")


def export_current(assignments, reviews):
    EXPORT_DIR.mkdir(parents=True, exist_ok=True)

    reviews_path = EXPORT_DIR / "review_responses_export.csv"
    progress_path = EXPORT_DIR / "reviewer_progress_export.csv"
    case_status_path = EXPORT_DIR / "case_completion_status_export.csv"
    disagreement_path = EXPORT_DIR / "adjudication_cases_export.csv"

    reviews.to_csv(reviews_path, index=False, encoding="utf-8-sig")
    all_reviewer_progress(assignments, reviews).to_csv(progress_path, index=False, encoding="utf-8-sig")
    case_completion_status(assignments, reviews).to_csv(case_status_path, index=False, encoding="utf-8-sig")
    disagreement_cases(reviews).to_csv(disagreement_path, index=False, encoding="utf-8-sig")

    return reviews_path, progress_path, case_status_path, disagreement_path


def admin_page(cases, assignments, reviews):
    progress_df = all_reviewer_progress(assignments, reviews)
    case_status_df = case_completion_status(assignments, reviews)
    disagreement_df = disagreement_cases(reviews)

    total_cases = len(cases)
    total_assignments = len(assignments)
    submitted_reviews = len(reviews)

    complete_cases = int((case_status_df["status"] == "complete").sum())
    partial_cases = int((case_status_df["status"] == "waiting_second_reviewer").sum())
    not_started_cases = int((case_status_df["status"] == "not_started").sum())

    total_assigned_functions = int(assignments["function_count"].sum())
    reviewed_functions = int(reviews["function_count"].sum()) if not reviews.empty else 0
    remaining_functions = total_assigned_functions - reviewed_functions
    completion_percent = round((submitted_reviews / total_assignments) * 100, 2) if total_assignments else 0

    topbar(
        "Admin Dashboard — IntrinsicVul-C/C++ Audit",
        "Reviewer progress, function-unit workload, case completion, and adjudication queue",
        [
            f"Cases: <b>{total_cases}</b>",
            f"Assignments: <b>{total_assignments}</b>",
            f"Submitted: <b>{submitted_reviews}</b>",
            f"Function tasks: <b>{total_assigned_functions}</b>",
        ],
    )

    c1, c2, c3, c4 = st.columns(4)
    with c1:
        metric_card("Total audit cases", total_cases, "Unique evidence packets", "dataset v1", "blue")
    with c2:
        metric_card("Complete cases", complete_cases, "Both reviewers submitted", "complete", "green")
    with c3:
        metric_card("Waiting second reviewer", partial_cases, "One reviewer submitted", "partial", "amber")
    with c4:
        metric_card("Not started cases", not_started_cases, "No review submitted", "pending", "red")

    c5, c6, c7, c8 = st.columns(4)
    with c5:
        metric_card("Reviewer assignments", total_assignments, "Case-review tasks", "", "blue")
    with c6:
        metric_card("Submitted reviews", submitted_reviews, f"{completion_percent}% assignment completion", "", "green")
    with c7:
        metric_card("Reviewed functions", reviewed_functions, "Function-level review tasks done", "", "purple")
    with c8:
        metric_card("Remaining functions", remaining_functions, "Function-level review tasks left", "", "amber")

    st.progress(completion_percent / 100 if total_assignments else 0)

    section("Reviewer progress")
    st.dataframe(progress_df, hide_index=True, width="stretch")

    section("Case completion status")
    status_counts_df = (
        case_status_df["status"]
        .value_counts()
        .rename_axis("status")
        .reset_index(name="count")
    )
    st.dataframe(status_counts_df, hide_index=True, width="stretch")
    st.bar_chart(status_counts_df.set_index("status"))

    section("Disagreement / adjudication cases")
    metric_card("Cases needing adjudication", len(disagreement_df), "Created after two reviewers disagree or select Adjudicate", "", "red")

    if len(disagreement_df):
        st.dataframe(disagreement_df, hide_index=True, width="stretch")
    else:
        st.info("No disagreement cases yet, or not enough double-reviewed cases.")

    section("Export current results")
    if st.button("Export CSV files"):
        paths = export_current(assignments, reviews)
        st.success("Export complete.")
        for p in paths:
            st.write(str(p))

    with st.expander("Raw reviews table"):
        st.dataframe(reviews, hide_index=True, width="stretch")


@st.cache_resource
def open_audit_spreadsheet():
    scopes = [
        "https://www.googleapis.com/auth/spreadsheets",
        "https://www.googleapis.com/auth/drive",
    ]

    try:
        gs = st.secrets["google_sheets"]
        spreadsheet_id = str(gs["spreadsheet_id"]).strip()
        service_account_json = str(gs["service_account_json"])
    except Exception as e:
        st.error("Google Sheets secrets are missing. Add [google_sheets] to Streamlit secrets.")
        st.exception(e)
        st.stop()

    try:
        info = json.loads(service_account_json)
        creds = Credentials.from_service_account_info(info, scopes=scopes)
        client = gspread.authorize(creds)
        return client.open_by_key(spreadsheet_id)
    except Exception as e:
        st.error("Could not connect to Google Sheets. Check API enablement, service account JSON, spreadsheet ID, and sheet sharing.")
        st.exception(e)
        st.stop()


@st.cache_data(ttl=300)
def load_cases():
    spreadsheet = open_audit_spreadsheet()

    try:
        ws = spreadsheet.worksheet("audit_case_chunks")
    except Exception as e:
        st.error("Missing Google Sheet worksheet: audit_case_chunks")
        st.exception(e)
        st.stop()

    records = ws.get_all_records()

    if not records:
        st.error("No audit case chunks found in Google Sheets worksheet: audit_case_chunks")
        st.stop()

    grouped = {}

    for record in records:
        audit_id = str(record.get("audit_id", "")).strip()
        if not audit_id:
            continue

        try:
            chunk_idx = int(record.get("chunk_idx", 0))
        except Exception:
            chunk_idx = 0

        chunk_text = str(record.get("chunk_text", ""))
        grouped.setdefault(audit_id, []).append((chunk_idx, chunk_text))

    cases = []

    for audit_id in sorted(grouped.keys()):
        chunks = sorted(grouped[audit_id], key=lambda x: x[0])
        case_json = "".join(chunk for _, chunk in chunks)

        try:
            cases.append(json.loads(case_json))
        except Exception as e:
            st.error(f"Could not reconstruct audit case from chunks: {audit_id}")
            st.exception(e)
            st.stop()

    if not cases:
        st.error("No audit cases could be reconstructed from Google Sheets.")
        st.stop()

    return cases


@st.cache_data(ttl=300)
def load_assignments():
    spreadsheet = open_audit_spreadsheet()

    try:
        ws = spreadsheet.worksheet("reviewer_assignments")
    except Exception as e:
        st.error("Missing Google Sheet worksheet: reviewer_assignments")
        st.exception(e)
        st.stop()

    records = ws.get_all_records()

    if not records:
        st.error("No reviewer assignments found in Google Sheets worksheet: reviewer_assignments")
        st.stop()

    df = pd.DataFrame(records)

    if "function_count" in df.columns:
        df["function_count"] = pd.to_numeric(df["function_count"], errors="coerce").fillna(0).astype(int)

    return df

cases = load_cases()
assignments = load_assignments()
conn = connect_db()
reviews = get_reviews_df(conn)

st.sidebar.markdown("## 🛠️ Audit Portal")
reviewer_id = require_login()

st.sidebar.markdown("---")
st.sidebar.markdown("### Current role")
st.sidebar.success(reviewer_id)
logout_button()

st.sidebar.markdown("### Storage")
st.sidebar.code("Google Sheets: reviews worksheet")

st.sidebar.markdown("### Audit cases")
st.sidebar.code("Google Sheets: audit_case_chunks worksheet")

st.sidebar.markdown(
    '<div class="footer-note">IntrinsicVul-C/C++ v1 manual validation portal.</div>',
    unsafe_allow_html=True,
)

if reviewer_id == "admin":
    admin_page(cases, assignments, reviews)
else:
    reviewer_page(conn, cases, assignments, reviews, reviewer_id)
