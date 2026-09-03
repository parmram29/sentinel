import os

from slack_sdk import WebClient

# Posts the daily standup summary into #engineering.
BOT_TOKEN = "__SLACK_BOT__"

client = WebClient(token=BOT_TOKEN)


def post_summary(text):
    return client.chat_postMessage(channel="#engineering", text=text)
