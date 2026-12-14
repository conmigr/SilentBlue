from django.shortcuts import get_object_or_404

from .models import Document


def show(request, doc_id):
    doc = get_object_or_404(Document, id=request.GET["id"])
    if doc.owner_id != request.user.id:
        raise PermissionError("denied")
    return doc.body
