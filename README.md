# File Sharing and Intrusion Log

File sharing REST API with an intrusion detection log.

## Features

- Sign-up and login (JWT)
- File upload and management
- Intrusion detection log (API)
- Dependencies to read PDF and Word files and to analyze network traffic (Scapy)

## Tech stack

Django 5.0.3, Django REST Framework, JWT (Simple JWT), SQLite

## Run it locally

```bash
git clone https://github.com/YannickMagayane/network.git
cd network
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python manage.py migrate
python manage.py createsuperuser
python manage.py runserver
```

## Code layout

- `network/`
- `project/`

## Author

**Yannick Magayane**, software engineer and data scientist in Lubumbashi, DR Congo

- Email: [yannickmagayaneyannick@gmail.com](mailto:yannickmagayaneyannick@gmail.com)
- LinkedIn: [yannick-magayane](https://www.linkedin.com/in/yannick-magayane-8509ba1ab/)
- GitHub: [YannickMagayane](https://github.com/YannickMagayane)
