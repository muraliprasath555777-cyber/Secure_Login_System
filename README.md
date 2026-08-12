# 🔐 Secure Login System

A secure login web application built using Flask, SQLite, and bcrypt password hashing.

## 🚀 Features

- User registration
- Secure password hashing using bcrypt
- User login authentication
- SQLite database
- SQL injection protection using parameterized queries
- Session management
- Protected dashboard
- Logout functionality
- Basic input validation

## 🛠️ Technologies Used

- Python
- Flask
- Flask-Bcrypt
- SQLite
- HTML
- CSS

## 🔒 Security Features

### Password Hashing
Passwords are never stored as plain text. They are securely hashed using bcrypt.

### SQL Injection Protection
Parameterized SQL queries are used instead of directly inserting user input into SQL statements.

### Session Management
Authenticated users are stored in a secure Flask session.

### Input Validation
Username and password inputs are validated before processing.

## 📂 Project Structure

```text
Secure_Login_System/
│
├── app.py
├── requirements.txt
├── README.md
├── .gitignore
└── users.db