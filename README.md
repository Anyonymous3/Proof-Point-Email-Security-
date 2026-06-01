# Proofpoint Email Security Dashboard (PoC)

A Proofpoint-inspired Email Security Dashboard proof-of-concept (PoC). Built with Node.js & Vanilla JS, it features drag-and-drop recursive folder ingestion to simulate heuristic threat detection. Includes real-time telemetry, live search filtering, and quarantine management to replicate an enterprise-level cybersecurity administrative interface.

## ✨ Features

* **Recursive Folder Ingestion:** Leverages the WebKit FileSystem API to allow administrators to drag-and-drop or browse local directories, parsing nested file structures seamlessly.
* **Heuristic Analysis Engine:** A custom Node.js pipeline that flags structural threats, identifying malicious file extensions (e.g., `.exe`, `.vbs`, `.xlsm`) and instantly sorting them by severity (Malware, BEC, Phishing).
* **Interactive UI & Live Telemetry:** Real-time data synchronization updates key performance indicators (KPIs) like "Blocked Today" and "Quarantined" counters, alongside dynamic threat distribution charts.
* **Administrative Search & Filtering:** A multi-parameter search bar filters recent threat records instantly by sender, subject, or threat type without reloading the page.
* **Quarantine Management:** Allows users to interact with blocked files, simulating the "Block" or "Release" actions of a real security analyst.

## 🛠️ Tech Stack

**Frontend**
* HTML5 & CSS3 (Custom CSS Variables, Flexbox, CSS Grid)
* Vanilla JavaScript (ES6+, Async/Await, Fetch API, FormData)

**Backend**
* Node.js & Express.js
* **Multer:** For handling `multipart/form-data` and in-memory file stream parsing.
* **Helmet & Cors:** For HTTP header security and Cross-Origin Resource Sharing.
* **Morgan:** For backend request logging.
* **UUID:** For generating unique identifiers for quarantined items.

## 🚀 Getting Started

### Prerequisites
Make sure you have [Node.js](https://nodejs.org/) installed on your local machine. 

### Installation

1. **Clone the repository:**
```bash
   git clone [https://github.com/yourusername/proofpoint-email-security.git](https://github.com/yourusername/proofpoint-email-security.git)
   cd proofpoint-email-security
npm install
npm install multer
npm install express cors helmet morgan multer uuid
npm start   
