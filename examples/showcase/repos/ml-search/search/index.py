"""Semantic search over the help centre: embeddings from OpenAI, vectors in Pinecone."""

import os

from openai import OpenAI
from pinecone import Pinecone

openai = OpenAI()  # reads OPENAI_API_KEY itself
index = Pinecone(api_key=os.environ["PINECONE__HELP_CENTRE__QUERY"]).Index("help-centre")


def search(question: str, k: int = 5) -> list[str]:
    vector = openai.embeddings.create(model="text-embedding-3-small", input=question).data[0].embedding
    return [match.id for match in index.query(vector=vector, top_k=k).matches]
