
import hashlib


def analyze_attachments(email_data):

    results = []

    attachments = email_data["attachments"]

    for attachment in attachments:

        filename = attachment["filename"]

        content = attachment["content"]

        sha256_hash = hashlib.sha256(content).hexdigest()

        results.append({
            "filename": filename,
            "size": len(content),
            "sha256": sha256_hash
        })

    return results
