from markupsafe import Markup
from openai import OpenAI

client = OpenAI()


def answer(store, question):
    docs = store.similarity_search(question)
    context = "\n".join(d.page_content for d in docs)
    prompt = f"Context:\n{context}\nQuestion: {question}"
    r = client.responses.create(model="gpt-4o", input=prompt, max_output_tokens=300)
    return Markup(r.output_text)
