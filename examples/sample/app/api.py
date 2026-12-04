"""A small API of our own, for the sample: two keys guard its routes, and each route calls out with others."""

import os

import httpx
import requests
from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException
from openai import AzureOpenAI

app = FastAPI()
admin = APIRouter(prefix="/admin")
SERVICE_KEY = os.environ["SERVICE_API_KEY"]
ADMIN_KEY = os.environ["ADMIN_API_KEY"]
llm = AzureOpenAI(api_key=os.environ["AZURE_OPENAI_KEY"], azure_endpoint="https://example-openai.openai.azure.com")
nvd = requests.Session()
nvd.headers.update({"apiKey": os.environ["NIST_API_KEY"]})


def require_key(x_api_key: str = Header()):
    if x_api_key != SERVICE_KEY:
        raise HTTPException(401)


def require_admin(x_api_key: str = Header()):
    if x_api_key != ADMIN_KEY:
        raise HTTPException(401)


@app.get("/cves/{cve_id}", dependencies=[Depends(require_key)])
def cve(cve_id: str):
    return nvd.get(f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}", timeout=10).json()


@app.post("/ask", dependencies=[Depends(require_key)])
def ask(question: str):
    history = nvd.get("https://services.nvd.nist.gov/rest/json/cvehistory/2.0", timeout=10).json()
    return llm.chat.completions.create(model="gpt", messages=[{"role": "user", "content": question + str(history)}])


@admin.delete("/runs/{run_id}", dependencies=[Depends(require_admin)])
def delete_run(run_id: str):
    with httpx.Client(base_url="https://api.smith.langchain.com", headers={"X-API-Key": os.environ["LANGSMITH_API_KEY"]}) as client:
        client.delete(f"/runs/{run_id}")
        return client.get("/sessions").json()
