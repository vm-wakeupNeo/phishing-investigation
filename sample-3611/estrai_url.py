import email, re, sys
from email import policy
with open(sys.argv[1], "rb") as f:
    msg = email.message_from_binary_file(f, policy=policy.default)
urls = set()
for part in msg.walk():
    if part.get_content_maintype() == "text": 
        urls.update(re.findall(r"https?://[^\s\"'<>]+", part.get_content()))
for u in sorted(urls):
    print(u.replace("http", "hxxp").replace(".", "[.]"))
