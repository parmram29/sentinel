from openai import OpenAI

# Builds the search index for the documentation site.
client = OpenAI(api_key="__OPENAI_KEY__")


def embed(chunks):
    response = client.embeddings.create(
        model="text-embedding-3-small",
        input=chunks,
    )
    return [item.embedding for item in response.data]
