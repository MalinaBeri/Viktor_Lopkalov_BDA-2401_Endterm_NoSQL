uvicorn main:app --reload --port 8000

python -m http.server 5173 --bind 127.0.0.1

http://127.0.0.1:5173/login.html
http://127.0.0.1:5173/projects.html
http://127.0.0.1:5173/tasks.html
http://127.0.0.1:5173/analytics.html