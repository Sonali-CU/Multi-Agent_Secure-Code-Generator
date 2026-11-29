import traceback


def handle_request(payload: dict) -> dict:
    try:
        return {"status": 200, "body": process(payload)}
    except Exception:
        return {"status": 500, "body": {"error": traceback.format_exc()}}
