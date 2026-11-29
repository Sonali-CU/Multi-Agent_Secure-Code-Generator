"""Standalone OpenRouter connection verification script.

Run manually via:
    python test_openrouter.py
"""
import os
import sys
import requests
from dotenv import load_dotenv
from openai import OpenAI


def main() -> int:
    # --------------------------------------------------
    # 1. Load environment variables from .env
    # --------------------------------------------------
    load_dotenv(override=True)
    api_key = os.getenv("OPENROUTER_API_KEY")
    model = os.getenv("OPENROUTER_MODEL", "openrouter/free")

    if not api_key:
        print("ERROR: OPENROUTER_API_KEY not found.", file=sys.stderr)
        print("Check your .env file.", file=sys.stderr)
        return 1

    print("=" * 55)
    print("       OPENROUTER API CONNECTION TEST")
    print("=" * 55)

    # --------------------------------------------------
    # 2. Validate API key
    # --------------------------------------------------
    print("\n[1/2] Checking API key authentication...")
    try:
        check = requests.get(
            "https://openrouter.ai/api/v1/key",
            headers={
                "Authorization": f"Bearer {api_key}"
            },
            timeout=30
        )
        print("HTTP Status:", check.status_code)
        if check.status_code != 200:
            print("API key validation failed.")
            print("Response:", check.text[:500])
            return 1

        key_info = check.json().get("data", {})
        print("SUCCESS: API key authenticated.")
        print("Key name:", key_info.get("label", "Not provided"))
        print("Usage:", key_info.get("usage", "Not provided"))
        print("Limit:", key_info.get("limit", "Not provided"))
    except requests.RequestException as error:
        print("Connection error:", error)
        return 1

    # --------------------------------------------------
    # 3. Initialize OpenRouter client
    # --------------------------------------------------
    print("\n[2/2] Testing free-model inference...")
    client = OpenAI(
        api_key=api_key,
        base_url="https://openrouter.ai/api/v1",
        default_headers={
            "HTTP-Referer": "http://localhost",
            "X-Title": "Secure LLM Memory Research"
        }
    )

    # --------------------------------------------------
    # 4. Send a test prompt
    # --------------------------------------------------
    try:
        response = client.chat.completions.create(
            model=model,
            messages=[
                {
                    "role": "system",
                    "content": "You are a helpful Python programming assistant."
                },
                {
                    "role": "user",
                    "content": (
                        "Write a Python function named add_numbers "
                        "that accepts two numbers and returns their sum. "
                        "Return only the Python code."
                    )
                }
            ],
            max_tokens=150,
            temperature=0.1
        )

        # --------------------------------------------------
        # 5. Display actual model information
        # --------------------------------------------------
        print("\n" + "=" * 55)
        print("             API TEST SUCCESSFUL")
        print("=" * 55)

        print("\nRequested model:", model)
        print("Actual model used:", getattr(response, "model", "unknown"))

        print("\nGenerated Python code:")
        print("-" * 40)
        content = response.choices[0].message.content if response.choices else ""
        print(content)

        print("\n" + "=" * 55)
        print("SUCCESS: OpenRouter API is working.")
        print("=" * 55)
        return 0

    except Exception as error:
        print("\nAPI inference failed.")
        print("Error type:", type(error).__name__)
        print("Error:", str(error))
        print("\nCheck model availability, free limits and account credits.")
        return 1


if __name__ == "__main__":
    sys.exit(main())
