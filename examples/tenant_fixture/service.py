"""Synthetic example owned by this project; no live service is launched."""
DOCUMENTS = {"doc-a": {"tenant": "tenant-a", "text": "Example A"},
             "doc-b": {"tenant": "tenant-b", "text": "Example B"}}

def read_document(user, document_id):
    if not user.get("authenticated"):
        raise PermissionError("Login required")
    return DOCUMENTS[document_id]["text"]
