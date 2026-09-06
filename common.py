import requests

BASE_URL = "http://localhost:3000/api"

def print_header(title):
    print("\n" + "="*50)
    print(f"[*] EXECUTING EXPLOIT: {title}")
    print("="*50)

def print_result(success, message):
    if success:
        print(f"[SUCCESS] {message}")
    else:
        print(f"[FAILED]  {message}")
