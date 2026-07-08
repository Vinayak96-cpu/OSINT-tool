from PIL import Image
import exifread
from PyPDF2 import PdfReader
from docx import Document
import os


def image_metadata(filepath):
    data = {}

    try:
        image = Image.open(filepath)

        data["file_type"] = "Image"
        data["format"] = image.format
        data["mode"] = image.mode
        data["resolution"] = f"{image.width} x {image.height}"

        with open(filepath, "rb") as f:
            tags = exifread.process_file(f)

        exif = {}

        for key, value in tags.items():
            exif[key] = str(value)

        data["exif"] = exif

    except Exception as e:
        data["error"] = str(e)

    return data


def pdf_metadata(filepath):
    data = {}

    try:
        reader = PdfReader(filepath)

        metadata = reader.metadata

        data["file_type"] = "PDF"
        data["pages"] = len(reader.pages)

        meta = {}

        if metadata:
            for key, value in metadata.items():
                meta[str(key)] = str(value)

        data["metadata"] = meta

    except Exception as e:
        data["error"] = str(e)

    return data


def docx_metadata(filepath):
    data = {}

    try:
        document = Document(filepath)

        props = document.core_properties

        data["file_type"] = "DOCX"

        data["metadata"] = {
            "author": props.author,
            "title": props.title,
            "subject": props.subject,
            "category": props.category,
            "comments": props.comments,
            "created": str(props.created),
            "modified": str(props.modified),
            "last_modified_by": props.last_modified_by,
            "revision": props.revision
        }

    except Exception as e:
        data["error"] = str(e)

    return data


def analyze_file(filepath):

    ext = os.path.splitext(filepath)[1].lower()

    if ext in [".jpg", ".jpeg", ".png"]:
        return image_metadata(filepath)

    elif ext == ".pdf":
        return pdf_metadata(filepath)

    elif ext == ".docx":
        return docx_metadata(filepath)

    return {
        "error": "Unsupported file format."
    }