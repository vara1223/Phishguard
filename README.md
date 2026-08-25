# PhishGuard AI v2.4 🛡️

Enterprise-grade AI cyber threat intelligence platform for real-time URL classification, phishing detection, WHOIS lookup, DNS intelligence, and SSL certificate validation.

---

## 🚀 Features

- **🧠 Real-Time URL Classification**: Heuristic and machine learning-powered analysis to detect phishing, malware, and fraudulent websites.
- **🔍 Domain & Threat Intelligence**: Integrated WHOIS lookup, DNS record inspection, and SSL certificate health checks.
- **📊 Security Reports & PDF Export**: Instant threat reports with detailed explanations downloadable as PDF documents.
- **⚡ User Dashboard**: Authentication, scan history, threat metrics, and saved intelligence reports powered by Supabase.
- **🌐 Zero-Dependency Web Architecture**: Self-contained, responsive UI with embedded modern CSS design and Vite support.

---

## 📂 Project Structure

```
Phishguard/
├── index.html                  # Landing page & feature showcase
├── scanner.html                # Interactive URL scanner & analyzer
├── analysis.html               # In-depth threat analysis view
├── dashboard.html              # User security dashboard
├── reports.html                # Threat history and reports
├── login.html / register.html  # User authentication pages
├── forgot-password.html        # Password recovery page
├── about.html / contact.html   # Information and support pages
├── app.js                      # Core frontend application logic
├── supabase.js                 # Supabase client configuration
├── generate_pdf.js             # Client-side PDF report generator
├── generate_explanation_pdf.js # PDF explanation report script
├── package.json                # Project dependencies and scripts
└── .gitignore                  # Git ignore rules
```

---

## 🛠️ Quick Start

### 1. Open Directly in Browser
You can open `index.html` directly in any modern browser without a build step.

### 2. Run with Vite (Dev Server)
```bash
# Install dependencies
npm install

# Start local development server
npm run dev
```

---

## 🔒 Security & Backend Integration

PhishGuard AI uses [Supabase](https://supabase.com) for real-time authentication and database persistence.

---

## 📄 License

This project is licensed under the MIT License.
