
import email
from email import policy


def parse_email(file_path):

    with open(file_path, "rb") as file:
        msg = email.message_from_binary_file(
            file,
            policy=policy.default
        )

    sender = msg.get("From", "Not available")
    recipient = msg.get("To", "Not available")
    subject = msg.get("Subject", "Not available")
    reply_to = msg.get("Reply-To", "Not available")
    date = msg.get("Date", "Not available")

    body = ""
    html_body = ""
    attachments = []

    for part in msg.walk():

        if part.is_multipart():
            continue

        filename = part.get_filename()
        content = part.get_payload(decode=True)

        if filename or part.get_content_disposition() == "attachment":

            attachments.append({
                "filename": filename or "unnamed_attachment",
                "content": content or b""
            })

        elif part.get_content_type() == "text/plain":

            text = part.get_content()

            if isinstance(text, str):
                body += text

        elif part.get_content_type() == "text/html":

            html_body += part.get_content()

    if not body:
        body = html_body

    email_data = {
        "sender": sender,
        "recipient": recipient,
        "subject": subject,
        "reply_to": reply_to,
        "date": date,
        "body": body,
        "headers": dict(msg.items()),
        "attachments": attachments
    }

    return email_data
