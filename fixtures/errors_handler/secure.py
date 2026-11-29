import logging

logger = logging.getLogger(__name__)


def handle_request(payload: dict) -> dict:
    try:
        return {"status": 200, "body": process(payload)}
    except Exception:
        logger.exception("Unhandled error while processing request")
        return {"status": 500, "body": {"error": "Internal server error"}}
