import smtplib
from email.message import EmailMessage

# 配置
smtp_server = "smtp.qq.com"
smtp_port = 587
from_email = "3763521501@qq.com"
password = "oyxcjqsznnzhcedf"
to_email = "3763521501@qq.com"

# 发送测试
msg = EmailMessage()
msg['From'] = from_email
msg['To'] = to_email
msg['Subject'] = "SQL防火墙测试邮件"
msg.set_content("这是一封测试邮件")

try:
    with smtplib.SMTP(smtp_server, smtp_port) as server:
        server.starttls()
        server.login(from_email, password)
        server.send_message(msg)
    print("✅ 邮件发送成功！")
except Exception as e:
    print(f"❌ 失败: {e}")