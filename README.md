# Browser Extension Based on OpenWPM for the Analysis of Web Tracking and Scoring of Web Pages

This project combines a Chrome browser extension, a FastAPI backend, and OpenWPM to analyze web tracking activities and generate an understandable privacy score for visited websites.

The system detects cookies, third-party requests, browser fingerprinting techniques, storage access, and other privacy-related mechanisms, presenting the results through both a lightweight popup interface and a detailed dashboard.

---

## Features

- Automated website analysis using OpenWPM
- Detection of first-party and third-party cookies
- Third-party traffic analysis
- Browser fingerprinting detection
- Storage and browser environment inspection
- Privacy score generation
- Chrome extension interface
- Detailed dashboard visualization

---

## Requirements

- Python 3.x
- Conda
- OpenWPM
- Google Chrome / Chromium

---

## Installation

Navigate to the OpenWPM directory:

```bash
cd OpenWPM
```

Activate the OpenWPM Conda environment:

```bash
conda activate openwpm
```

Install all required dependencies:

```bash
./install.sh
```

The installation script automatically installs the dependencies required by the backend and extension components.

---

## Running the Backend

Start the FastAPI server:

```bash
uvicorn plugin1:app --reload
```

---

## Loading the Extension

1. Open Chrome.
2. Navigate to:

```text
chrome://extensions
```

3. Enable **Developer Mode**.
4. Click **Load unpacked**.
5. Select the Extension folder.

Once loaded, the extension will automatically communicate with the FastAPI backend to launch analyses and retrieve results.

---

## Architecture

### Browser Extension

Responsible for:

- Monitoring navigation events.
- Triggering website analyses.
- Displaying privacy information to the user.
- Synchronizing analysis state with the backend.

### FastAPI Backend

Responsible for:

- Receiving analysis requests.
- Managing OpenWPM browser instances.
- Processing collected telemetry.
- Generating privacy reports and scores.

### OpenWPM Infrastructure

Responsible for:

- Crawling websites.
- Collecting network requests.
- Recording cookies and JavaScript telemetry.
- Storing measurements in SQLite databases.

---

## Usage

1. Start the backend server.
2. Visit any website.
3. Open the extension popup.
4. Wait for the analysis to complete.
5. Review the generated privacy score.
6. Open the dashboard for a detailed analysis report.

---

## Disclaimer

This project was developed as part of a Master's Thesis focused on web tracking analysis, privacy measurement, and user-oriented privacy assessment using OpenWPM.
