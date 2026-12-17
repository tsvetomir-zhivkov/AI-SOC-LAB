import os 
from dotenv import load_dotenv
from openai import OpenAI

load_dotenv()
client = OpenAI(base_url=os.environ["LLM_BASE_URL"],api_key=os.environ["LLM_API_KEY"])

reply = client.chat.completions.create(
    model=os.environ["LLM_MODEL"],
    messages=[
        {"role":"system", "content": "You are a network security expert. Answer in 2 sentences."},
        {"role":"user", "content": "What does an nmap SYN scan look like on the network?"},
    ],
    temperature=0,
)
print(reply.choices[0].message.content)
print("tokens used:", reply.usage)
