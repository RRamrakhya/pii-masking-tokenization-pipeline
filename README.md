# PII Protection: Tokenization, Masking and Scanning

Protect personal data in an analytics pipeline **without breaking the analytics**: deterministic keyed tokens that still join, masking and generalization for display, a free-text PII scanner, a release gate that fails when something sensitive slips through, and a token vault that supports the right to erasure.

[![CI](https://github.com/RRamrakhya/pii-masking-tokenization-pipeline/actions/workflows/ci.yml/badge.svg)](https://github.com/RRamrakhya/pii-masking-tokenization-pipeline/actions/workflows/ci.yml)

**Author:** Kareena Ramrakhya · [github.com/RRamrakhya](https://github.com/RRamrakhya)

## The production problem

Analytics needs customer-level data. Privacy law (GDPR, CCPA/CPRA, HIPAA and others) and basic security hygiene say analysts and downstream systems should not see names, e-mails, phone numbers or card numbers they do not need. Typical mistakes:

* "We hash the e-mail with SHA-256, so it is anonymous." It is not: anyone with a list of candidate e-mails can recompute the hashes and re-identify everyone.
* Dropping the identifier breaks joins between tables.
* Structured columns are cleaned, but **free text** (support tickets, notes) still contains e-mails, phone numbers and card numbers typed by customers.
* Nothing *verifies* that the "safe" output is actually safe.
* A deletion request arrives and the value is scattered across dozens of derived tables.

## What is implemented

| Technique | Code | Use it when |
|---|---|---|
| **Keyed deterministic tokenization** (HMAC-SHA256) | `pii/tokenize.py` | you need joins, group-bys and distinct counts on an identifier, but never the value itself |
| **Masking** | `pii/mask.py` | a human must see a *hint* (last 4 digits, `a***@domain.com`) |
| **Generalization** | `pii/mask.py` | the value is needed only coarsely: birth date → 10-year age band (ages 90+ merged) or birth year, ZIP → first 3 digits |
| **Dropping** | `Policy.drop` | the column is simply not needed |
| **Free-text scanner / redactor** | `pii/scan.py` | text columns: e-mail, phone, US SSN, payment card (Luhn-validated, issuer prefix checked), IPv4 |
| **Release gate** | `find_residual_pii` | scan every text column of an output and fail the pipeline if anything is found |
| **Token vault** | `pii/vault.py` | re-identification by authorised staff, and erasure (delete one row and every downstream copy is permanently unlinkable) |
| **Declarative policy** | `pii/pipeline.py` | one reviewable object lists what happens to every column; typos and double-configured columns fail loudly |

### Properties of the tokens

`token = "tok_" + first 32 hex of HMAC-SHA256(secret_key, "<field>|<normalised value>")`

* **Deterministic**: the same e-mail always gives the same token, so `JOIN`, `GROUP BY` and `COUNT(DISTINCT)` still work.
* **Normalised**: `" Ana@X.com"` and `"ana@x.com"` are the same person.
* **Keyed**: without the key nobody can confirm a guess (shown in the demo, section 3).
* **Field-scoped**: the same value in two different fields gets different tokens, so datasets cannot be linked by token by accident.
* **Missing stays missing**: `None`/empty never becomes a token that makes all missing values look like one person.

### About the key (important)

The secret key is what protects the data. In real use, **load it from your secret manager into the `PII_TOKEN_KEY` environment variable**; `Tokenizer.from_env()` refuses to run without it and has no default. The repository contains one public constant, `DEMO_KEY`, **for the demo and tests only**. Because it is public, anything tokenized with it is *not* protected. Rotating the key changes every token, so plan for re-tokenizing downstream tables.

## Architecture

```mermaid
flowchart LR
  RAWPII["Raw customers / orders / tickets<br/>(synthetic PII)"] --> POL{"Policy per column<br/>token, mask, generalize, drop"}
  KEY["Secret key<br/>PII_TOKEN_KEY from env / secret manager"] --> TOK["Tokenizer<br/>HMAC-SHA256, deterministic"]
  POL --> TOK
  POL --> MASK["mask_email, mask_phone, mask_card<br/>generalize dob, age, zip"]
  TOK --> VAULT[("Token vault<br/>token to original, access controlled")]
  TOK --> SAFE["Protected dataset"]
  MASK --> SAFE
  SAFE --> SCAN["scan: find_residual_pii()<br/>regex + Luhn on free text"]
  SCAN -->|"findings"| FAIL["fail the pipeline"]
  SCAN -->|"clean"| PUB["publish to analytics"]
```

The diagram above is Mermaid, which GitHub renders directly. The same diagram is exported as an image at `docs/architecture.png` (source: `docs/architecture.mmd`).

![Architecture diagram](docs/architecture.png)

### How this maps to Azure, Snowflake, Databricks and SQL Server

| Piece in this repo | Azure / Snowflake equivalent |
|---|---|
| Masking functions (`mask_email`, `mask_card`) | **Snowflake Dynamic Data Masking** policies on columns; **Azure SQL Dynamic Data Masking** (`MASKED WITH (FUNCTION = 'email()')`) |
| Deterministic tokens (joinable across tables) | The same idea as a keyed hash; in Databricks use column masks with Unity Catalog |
| `PII_TOKEN_KEY` | **Azure Key Vault** secret, read by ADF or a Databricks secret scope; the key in the demo is clearly marked DEMO ONLY |
| Token vault | A locked-down Azure SQL table or Snowflake schema with its own role |
| `find_residual_pii()` scan | A pre-publish check in a Databricks notebook or ADF pipeline step |
| Protected dataset | The table that Power BI and SSRS users are granted access to, with row-level security where needed |

Dynamic masking protects at query time; tokenization changes the stored data. This repo does the latter, and the section "Limitations" lists what it does not cover. Reference mapping only.

## Data

Fully **synthetic**: `pii/generate.py` makes 5,000 fake customers (names, e-mails, phones, birth dates, ZIPs and Luhn-valid but fictitious card numbers), 20,000 orders and 2,000 support tickets whose free text contains PII planted at **known positions**, plus look-alikes that must not be flagged (16-digit order numbers, version strings). Knowing exactly what was planted lets the demo and tests measure the scanner's precision and recall. Nothing real is involved; all names and numbers are invented.

## Real output

Unedited output of `python -m pii.demo` (also in `docs/demo_output.txt`):

```text
Synthetic data: 5,000 customers, 20,000 orders, 2,000 support tickets (all fake people)

== 1. Column policy: tokenize / mask / generalize / drop
  BEFORE (customers.head(3)):
    full_name                    email             phone date_of_birth zip_code      card_number
  Elena Smith elena.smith0@example.com +1 (460) 821-5213    1937-07-17    76909 4233947357219693
    Leo Rossi   leo.rossi1@example.com +1 (223) 822-2661    1961-12-03    13824 4400509783610320
   Farid Chen  farid.chen2@example.com +1 (888) 829-4964    1986-06-28    94774 4668436636096316
  AFTER:
                                 email        phone age_band  zip3         card_number
  tok_29174671097eda2496789c9529ffa3ac ***-***-5213    80-89 769XX ****-****-****-9693
  tok_29bd1d6703397641acaeda2eaadcaef6 ***-***-2661    60-69 138XX ****-****-****-0320
  tok_40ccf17f491a6c1f971a55b63d57ead8 ***-***-4964    30-39 947XX ****-****-****-6316
  columns removed: ['full_name']
  email masking alternative (when a human must read it): e***@example.com

== 2. Tokens still join: orders x customers on tokenized email
  raw join rows=20,000   tokenized join rows=20,000   identical plan per order: True
  distinct customers by token: 4,902 == by raw email: 4,902
  normalisation: 'ANA@X.COM ' and 'ana@x.com' share a token: True
  missing values stay missing: None
  field scoping: same value in field 'email' vs 'login' -> different tokens: True

== 3. Why keyed HMAC and not a plain hash (dictionary attack on 5,000 known emails)
  SHA-256 column re-identified by guessing: 5,000/5,000
  HMAC tokens re-identified without the key: 0/5,000

== 4. Free-text scanner on support tickets (planted PII known exactly)
  kind          found  false+  missed
  credit_card     223      10       0
  email          1002       0       0
  ip_address      162       0       0
  phone           598       0       0
  ssn              98       0       0
  overall precision=0.995 recall=1.000  (574 tickets carry a random 16-digit order number and a version string as bait; a few order numbers still look like valid cards, which is why this is a baseline and not a guarantee)
  example ticket : Please cancel my subscription. My number is +1 (902) 375-7183. Card on file 4463 2391 0066 3596. Seen from 201.160.74.158.
  after redaction: Please cancel my subscription. My number is [PHONE]. Card on file [CREDIT_CARD]. Seen from [IP_ADDRESS].

== 5. Release gate: scan the 'safe' outputs for anything still sensitive
  raw tickets residual PII per column : {'body': 2093}
  redacted tickets residual PII       : none
  raw customers residual PII          : {'email': 5000, 'phone': 5000, 'card_number': 5000}
  protected customers residual PII    : none
  forgot to handle phone/card -> gate reports: {'phone': 5000, 'card_number': 5000}

== 6. Right to erasure with a vault (random tokens, original kept in a separate store)
  vault holds 1,000 subjects; grace.lopez316@example.com -> vt_54fb442e908b277187a37da9dce61c3a; rows in fact table for this subject: 11
  authorised lookup before erasure: grace.lopez316@example.com
  forget() removed 1 vault row; lookup now: None; downstream rows untouched (11) but permanently unlinkable to a person
  the same email tokenized again gets a NEW token (no resurrection): True
```

### Reading the output

* **Section 2, joins survive**: the tokenized orders-to-customers join returns the same 20,000 rows with the same plan per order as the raw join, and the number of distinct customers is unchanged.
* **Section 3, why HMAC**: with a plain SHA-256 column, a candidate list re-identifies **5,000 of 5,000** people. The keyed tokens re-identify **0 of 5,000** without the key.
* **Section 4, the scanner**: recall is 1.0 on the planted data. Precision is about 0.995: of the 16-digit order numbers planted as bait, a handful still pass both the Luhn checksum and the issuer-prefix check and are flagged as cards. That is expected: a **checksum alone cannot prove a number is a card**, so a scanner like this is a *baseline that errs toward over-redaction*.
* **Section 5, the release gate** finds PII in all raw data, finds none in the protected outputs, and (last line) **catches a policy that forgot to handle two columns**.
* **Section 6, erasure**: after `forget()`, the original value is gone from the vault, the downstream rows remain but can no longer be linked to a person, and the same e-mail tokenized again gets a *new* token.

## Design decisions and trade-offs

* **HMAC tokens vs vault tokens.** HMAC needs no storage and is stable across systems, but cannot be reversed or erased individually (rotate the key to invalidate everything). Vault tokens are random and erasable but require a protected lookup store. Many platforms use both.
* **Normalise before tokenizing**, or the "same" person gets several tokens.
* **Generalize before you drop precision elsewhere.** A birth year plus a 3-digit ZIP plus a rare occupation can still single someone out (k-anonymity); generalization lowers risk, it does not remove it.
* **Fail closed.** The residual-PII gate is the control that makes the rest trustworthy.

## Limitations (read these)

* The scanner uses **patterns, not language understanding**. It will **not** find names, street addresses, medical details or free-form identifiers; use a named-entity recognition model for that. The demo's gate does not flag the `full_name` column for the same reason, which is why the policy drops it explicitly.
* Phone and SSN patterns follow US formats. Other countries need their own formats.
* This repository shows engineering patterns. It is **not legal advice and not a compliance certification**; real programs also need access controls, audit logs, retention policies and a data-protection review.

## Tests

`python -m pytest -q` runs 11 tests: token properties (determinism, normalisation, field scoping, key dependence, missing values), key handling (short keys rejected, `from_env` refuses to run without a key), every masking and generalization function including age-band edge cases, the Luhn checksum and issuer filter, each scanner detector and its false-positive traps, non-overlapping findings and redaction, policy validation, **tokenized join equals raw join**, the gate catching leaks, scanner recall and precision on planted PII, and vault round-trip plus erasure.

## Further reading (search by title)

* HHS: "Guidance Regarding Methods for De-identification of Protected Health Information" (the Safe Harbor method).
* PCI DSS: rules for displaying and storing primary account numbers.

## Run it yourself

Requires Python 3.12 or newer (CI uses 3.12). Everything runs locally and offline; no accounts, keys or downloads are needed.

```bash
git clone https://github.com/RRamrakhya/pii-masking-tokenization-pipeline.git
cd pii-masking-tokenization-pipeline
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m pytest -q                # 11 tests
python -m pii.demo
```

## Project layout

```text
pii-masking-tokenization-pipeline/
├── .github/
│   └── workflows/
│       └── ci.yml
├── docs/
│   ├── architecture.mmd
│   ├── architecture.png
│   └── demo_output.txt
├── pii/
│   ├── __init__.py
│   ├── demo.py
│   ├── generate.py
│   ├── mask.py
│   ├── pipeline.py
│   ├── scan.py
│   ├── tokenize.py
│   └── vault.py
├── tests/
│   └── test_pii.py
├── .gitignore
├── README.md
└── requirements.txt
```

A GitHub Actions workflow (`.github/workflows/ci.yml`) installs the pinned requirements, runs the tests and the demo on every push.

To use real keys, set the environment variable before running your own code: `export PII_TOKEN_KEY="<value from your secret manager>"` and build the tokenizer with `Tokenizer.from_env()`.

