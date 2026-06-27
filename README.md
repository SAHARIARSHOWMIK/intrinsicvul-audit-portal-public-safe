# IntrinsicVul-C/C++ Streamlit Cloud Audit App

This is the cloud-ready reviewer portal for the IntrinsicVul-C/C++ v1 manual audit.

## Included files

- app.py
- audit_cases.jsonl
- reviewer_assignments.csv
- requirements.txt
- .streamlit/config.toml

## Not committed

- .streamlit/secrets.toml
- audit_reviews.sqlite
- exports/

## Important

This version adds reviewer/admin password authentication.

Before real Streamlit Cloud deployment, persistent review storage should be switched from local SQLite to Google Sheets or Supabase.
