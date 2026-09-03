from twilio.rest import Client

# Sends delivery notifications to customers.
ACCOUNT_SID = "__TWILIO_SID__"
AUTH_TOKEN = "Nx7Vb3Zq6Hf1LcWm4Kp9Rt2Ys0Jd5Eg"

client = Client(ACCOUNT_SID, AUTH_TOKEN)


def notify(to, body):
    return client.messages.create(to=to, from_="+15550100", body=body)
