# Student portal

Teacher posts lessons, homework and exams for each class. Students open them and upload their answers. Teacher downloads the work and gives a score and feedback.

## Start it
1. Install Python 3.8 or newer (python.org). Nothing else to install.
2. Put `app.py` in a folder and run: `python3 app.py` (on Windows: `python app.py`)
3. First run prints the teacher password. Write it down. Username is `teacher`.
4. Open http://localhost:8000

Data is kept in `portal.db` and uploaded files in the `uploads` folder, next to `app.py`. Copy both to back up.

## First use
1. Log in as teacher, add your 6 classes.
2. Students page: add each student (name, username, password) and tick their classes. Run the form again with the same username to enroll them in another class or reset their password.
3. Open a class and post a lesson, homework or exam.

## Rules built in
- Students see only their own classes.
- Homework: late uploads are allowed and marked late. A student can replace the file until you mark it.
- Exam: opens and closes at the times you set, and accepts one upload only.
- Files: pdf, doc, docx, ppt, pptx, xls, xlsx, jpg, jpeg, png, txt, mp4, up to 25 MB. Change `ALLOWED` and `MAX_MB` at the top of `app.py`.

## Let students reach it
- Same school Wi-Fi: students open `http://YOUR-COMPUTER-IP:8000` (find the IP in your network settings).
- From home: run it on a small rented server (VPS) and put it behind HTTPS (for example with Caddy). Do this before real student data goes in, because passwords travel over the connection.

## Not included yet
Deleting or editing posted items, student self-service password reset, notifications, Excel export of scores. Ask Claude to add any of these.
