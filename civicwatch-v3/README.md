# CivicWatch AI v3
Citizen app: http://127.0.0.1:8000/   Staff app: http://127.0.0.1:8000/admin (staff login only; the page is never sent to citizens)
Setup: python -m venv .venv ; activate ; pip install -r requirements.txt ; copy .env.example .env (add API key + STAFF_CODE) ; uvicorn main:app --reload
Staff accounts: open /admin/login, enter email, password and the STAFF_CODE, click "Create staff account".
Own YOLOv8 model: pip install ultralytics, train, copy best.pt to models/pothole.pt.
Docker: docker build -t civicwatch . ; docker run -p 8000:8000 --env-file .env civicwatch
Notes: use HTTPS when deployed (needed for phone GPS and installing the app). Face/plate blur is best-effort.
