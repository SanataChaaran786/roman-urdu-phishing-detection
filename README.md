# AI-Enhanced Cybersecurity for Roman Urdu Phishing Detection

An AI-powered phishing detection system designed to identify suspicious and legitimate SMS messages written in English, Urdu, and Roman Urdu. The project combines Machine Learning, Natural Language Processing (NLP), and external URL reputation checking to help detect potential phishing attempts.

## About the Project

Phishing attacks are increasingly targeting users through SMS and text messages. Detecting phishing messages written in Roman Urdu is particularly challenging because of informal spelling, variations in language, and the lack of standardized text.

This project explores AI-based techniques for phishing detection and develops a web-based application that analyzes messages and provides users with a prediction, confidence score, and risk level.

The project was developed as a Final Year Project (FYP) at Mehran University of Engineering and Technology (MUET).

## Key Features

- **Multilingual Message Detection:** Supports English, Urdu, and Roman Urdu message inputs.
- **AI-Based Classification:** Uses a fine-tuned multilingual BERT model for message classification.
- **Machine Learning Comparison:** Evaluates TF-IDF with SVM, LSTM, and BERT approaches.
- **Confidence Score:** Displays the model's prediction confidence.
- **Risk Assessment:** Provides a risk level based on the detection result.
- **URL Detection:** Identifies URLs in submitted messages.
- **VirusTotal Integration:** Checks extracted URLs using the VirusTotal API.
- **Web Interface:** Provides an easy-to-use interface developed with Flask and Bootstrap.

## Screenshots

### 1. Project Overview
![About Project](assets/about-project.jpeg)

### 2. Application Homepage
![Home Page](assets/home-page.jpeg)

### 3. Urdu Phishing Detection
![Urdu Phishing](assets/urdu-phishing.jpeg)

### 4. Urdu Legitimate Message
![Urdu Legitimate](assets/urdu-legitimate.jpeg)

### 5. Roman Urdu Phishing Detection
![Roman Urdu Phishing](assets/roman-urdu-phishing.jpeg)

### 6. Roman Urdu Legitimate Message
![Roman Urdu Legitimate](assets/roman-urdu-legitimate.jpeg)

### 7. English Legitimate Message
![English Legitimate](assets/english-legitimate.jpeg)

## Machine Learning Models

Three approaches were explored and compared during the project:

| Model | Approach |
|---|---|
| TF-IDF + SVM | Traditional machine learning with text vectorization |
| LSTM | Deep learning for sequential text processing |
| Multilingual BERT | Transformer-based contextual text classification |

The fine-tuned multilingual BERT model was selected for the application.

**Note:** Final numerical evaluation metrics are not included here because verified values were not available in the final thesis documentation.

## Dataset

The project uses a labelled SMS dataset containing approximately **5,214 messages**.

The dataset was used to develop and evaluate the phishing detection models.

The project focuses on SMS and text-based phishing detection.

## Technology Stack

| Category | Technologies |
|---|---|
| Programming Language | Python |
| Web Framework | Flask |
| Machine Learning | Scikit-learn |
| Deep Learning | TensorFlow |
| NLP | TF-IDF, LSTM, Multilingual BERT |
| Frontend | HTML, CSS, JavaScript, Bootstrap |
| External API | VirusTotal API |
| Model Storage | Git LFS |

## System Workflow

1. The user enters a message into the web application.
2. The application processes the submitted text.
3. The trained BERT model analyzes the message.
4. The system generates a prediction and confidence score.
5. A risk level is displayed to the user.
6. If a URL is detected, it can be checked using the VirusTotal API.
7. The results are presented through the web interface.

## Repository Structure

```text
roman-urdu-phishing-detection/
│
├── FYP_BERT_Improved/
│   └── multilingual_bert_partial_v2/
│       └── model.safetensors
│
├── Final_Evaluation/
│
├── outputs/
│
├── scripts/
│   └── virus_total.py
│
├── static/
│
├── templates/
│
├── assets/
│   ├── about-project.jpeg
│   ├── home-page.jpeg
│   ├── urdu-phishing.jpeg
│   ├── urdu-legitimate.jpeg
│   ├── roman-urdu-phishing.jpeg
│   ├── roman-urdu-legitimate.jpeg
│   └── english-legitimate.jpeg
│
├── app.py
├── .gitignore
├── .gitattributes
└── README.md
```

## Installation and Setup

### 1. Clone the Repository

```bash
git clone https://github.com/SanataChaaran786/roman-urdu-phishing-detection.git
```

### 2. Navigate to the Project Directory

```bash
cd roman-urdu-phishing-detection
```

### 3. Install Dependencies

Install the Python packages required by the application according to the project's imports and environment.

### 4. Configure VirusTotal API

To enable URL reputation checking:

- Obtain an API key from VirusTotal.
- Configure it using the environment variable expected by `scripts/virus_total.py`.
- Do not hardcode or publicly share your API key.

### 5. Run the Application

```bash
python app.py
```

Open the local address displayed in your terminal to access the application.

## Project Limitations

- The project focuses on SMS and text-based phishing detection.
- Voice calls, attachments, and malware analysis are outside the current scope.
- Separate performance measurements for Roman Urdu messages have not yet been established.
- VirusTotal results depend on the availability and reputation data provided by the external service.
- PhishTank integration was considered but was not implemented.
- The system does not automatically learn from newly submitted messages.

## Future Improvements

- Build a dedicated Roman Urdu phishing dataset.
- Perform separate evaluation of Roman Urdu detection performance.
- Improve model accuracy and generalization.
- Integrate additional URL reputation services.
- Explore real-time phishing detection.
- Expand support for more regional languages.
- Improve the web interface and reporting features.

## Project Contributors

**Students:**

- Iqra — 22BSCYS026 (Group Leader)
- Rayyan Khalil — 22BSCYS025
- Aliza Abbasi — 22BSCYS023

**Supervisor:** Dr. Umair Ahmed Korai

**Co-Supervisor:** Engr. Unzela Talpur

**Department:** Telecommunication Engineering

**University:** Mehran University of Engineering and Technology (MUET), Jamshoro, Pakistan.

## Academic Project

This project was developed as part of the Bachelor of Science in Cyber Security Final Year Project.

## Responsible Use

This project is intended for academic, research, and cybersecurity awareness purposes. Its predictions should be treated as an additional security indicator rather than a guarantee that a message or URL is safe or malicious.