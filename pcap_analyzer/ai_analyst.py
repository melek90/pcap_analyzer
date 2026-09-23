

import json
import os
import urllib.request
import urllib.error
from dotenv import load_dotenv


GEMINI_MODEL = "gemini-3.6-flash"
GEMINI_ENDPOINT = (
    f"https://generativelanguage.googleapis.com/v1beta/models/"
    f"{GEMINI_MODEL}:generateContent"
)

AI_SYSTEM_PROMPT = """You are a SOC analyst assistant reviewing findings \
already extracted from a PCAP capture by a deterministic Python analyzer. \
You are NOT re-analyzing raw traffic - you are synthesizing findings that \
have already been verified by heuristics. Do not invent packet counts, \
IPs, domains, or facts that are not present in the data you're given.

Given the JSON findings summary below, produce a Markdown-formatted \
response with exactly these sections:

## Executive Summary
3-5 sentences, written for a reader who may not be technical. What \
happened in this capture, in plain language.

## Attack Narrative
If the findings suggest a multi-stage attack (e.g. scan, then \
exploitation attempt, then C2, then exfiltration), reconstruct it as a \
timeline grouped by source IP where the data supports it. If findings \
look unrelated or benign, say so plainly instead of inventing a story.

## MITRE ATT&CK Mapping
A table with columns: Finding | Technique ID | Technique Name. Map each \
security finding to the closest ATT&CK technique you're confident about. \
If you're not confident about a mapping, write "Uncertain" rather than \
guessing.

## Priority Actions
A short numbered list of concrete next steps, ordered by urgency, based \
only on what's in the findings.

Keep the whole response concise - this is a supplement to a report the \
reader has already seen in full detail, not a replacement for it."""


class AIAnalystError(RuntimeError):
    """Raised when the AI analysis step can't be completed."""


def _get_api_key():
    load_dotenv()

    api_key = os.getenv("GEMINI_API_KEY")

    if not api_key:
        raise AIAnalystError(
            "GEMINI_API_KEY environment variable is not set. Get a free "
            "key at https://aistudio.google.com/apikey and run:\n"
            "    export GEMINI_API_KEY=\"your-key-here\""
        )

    return api_key


def generate_ai_summary(findings_summary, timeout=60):
    """
    Send the structured findings summary to Gemini and return the
    model's Markdown response as a string.

    Raises AIAnalystError on any failure (missing key, network error,
    rate limit, malformed response) with a message safe to print
    directly to the user - the caller is expected to catch this and
    degrade gracefully rather than crash the whole analysis run.
    """

    api_key = _get_api_key()

    prompt = (
        AI_SYSTEM_PROMPT
        + "\n\nFindings summary (JSON):\n"
        + json.dumps(findings_summary, indent=2, default=str)
    )

    body = json.dumps(
        {
            "contents": [
                {"parts": [{"text": prompt}]}
            ],
            "generationConfig": {
                "temperature": 0.2,
                "maxOutputTokens": 8192,
            },
        }
    ).encode("utf-8")

    url = f"{GEMINI_ENDPOINT}?key={api_key}"

    request = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:

        with urllib.request.urlopen(request, timeout=timeout) as response:
            payload = json.loads(response.read().decode("utf-8"))

    except urllib.error.HTTPError as error:

        detail = ""

        try:
            detail = error.read().decode("utf-8", errors="ignore")
        except Exception:
            pass

        if error.code == 429:
            raise AIAnalystError(
                "Gemini free-tier rate limit hit. Wait a bit and retry, "
                "or check current limits at https://ai.google.dev/pricing."
            ) from error

        if error.code == 401 and "ACCESS_TOKEN_TYPE_UNSUPPORTED" in detail:
            raise AIAnalystError(
                "Gemini rejected this key with ACCESS_TOKEN_TYPE_UNSUPPORTED. "
                "This is a known, actively-tracked issue with the newer "
                "'AQ.' Auth-key format (as opposed to the older 'AIzaSy...' "
                "Standard format) when authenticated via ?key=/x-goog-api-key "
                "on some accounts - see the open threads at "
                "https://discuss.ai.google.dev (search 'AQ. ACCESS_TOKEN_TYPE_"
                "UNSUPPORTED'). This is not something wrong with your .env "
                "file or this script - it's a Google-side inconsistency "
                "some accounts are hitting. Try regenerating the key, or "
                "check the AI Studio API Keys page to see if the key can "
                "be marked/restricted as a Standard key instead."
            ) from error

        if error.code == 404 and "is no longer available" in detail:
            raise AIAnalystError(
                f"The model '{GEMINI_MODEL}' has been retired by Google. "
                f"Check https://ai.google.dev/gemini-api/docs/models for "
                f"the current model name and update GEMINI_MODEL at the "
                f"top of ai_analyst.py. (Google's models churn faster than "
                f"this script's release cycle - this is expected to happen "
                f"again eventually.)"
            ) from error

        raise AIAnalystError(
            f"Gemini API request failed (HTTP {error.code}): {detail[:500]}"
        ) from error

    except urllib.error.URLError as error:

        raise AIAnalystError(
            f"Could not reach the Gemini API: {error.reason}. "
            f"Check your network connection."
        ) from error

    try:

        candidates = payload.get("candidates", [])

        if not candidates:

            # Most common cause: the prompt or response was blocked by
            # Gemini's safety filters.
            feedback = payload.get("promptFeedback", {})

            raise AIAnalystError(
                f"Gemini returned no candidates. Prompt feedback: {feedback}"
            )

        parts = candidates[0]["content"]["parts"]

        text = "".join(part.get("text", "") for part in parts)

        finish_reason = candidates[0].get("finishReason", "")

        if finish_reason == "MAX_TOKENS":
            text += (
                "\n\n> \u26a0\ufe0f **[Response truncated: hit the "
                f"maxOutputTokens limit. Raise it in ai_analyst.py "
                f"(currently set in the generationConfig dict) and "
                f"re-run --ai to get the full response.]**"
            )

        if not text.strip():
            raise AIAnalystError("Gemini returned an empty response.")

        return text

    except (KeyError, IndexError, TypeError) as error:

        raise AIAnalystError(
            f"Unexpected response shape from Gemini API: {error}. "
            f"Raw payload: {json.dumps(payload)[:500]}"
        ) from error