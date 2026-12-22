# Partage de fichiers et journal d'intrusions

API REST de partage de fichiers avec un journal de détection d'intrusions.

## Fonctionnalités

- Inscription et connexion (JWT)
- Envoi et gestion de fichiers
- Journal de détection d'intrusions (API)
- Dépendances pour lire PDF et Word, et pour l'analyse réseau (Scapy)

## Technologies

Django 5.0.3, Django REST Framework, JWT (Simple JWT), SQLite

## Lancer le projet en local

```bash
git clone https://github.com/YannickMagayane/network.git
cd network
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python manage.py migrate
python manage.py createsuperuser
python manage.py runserver
```

## Organisation du code

- `network/`
- `project/`

## Auteur

**Yannick Magayane**, ingénieur logiciel et data scientist à Lubumbashi (RD Congo)

- E-mail : [yannickmagayaneyannick@gmail.com](mailto:yannickmagayaneyannick@gmail.com)
- LinkedIn : [yannick-magayane](https://www.linkedin.com/in/yannick-magayane-8509ba1ab/)
- GitHub : [YannickMagayane](https://github.com/YannickMagayane)
