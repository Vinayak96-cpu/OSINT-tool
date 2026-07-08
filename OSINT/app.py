from flask import Flask, render_template, request, jsonify
from werkzeug.utils import secure_filename
import os

from utils.website import analyze_website
from utils.filemeta import analyze_file

app = Flask(__name__)

UPLOAD_FOLDER = "uploads"
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER

ALLOWED_EXTENSIONS = {
    "jpg",
    "jpeg",
    "png",
    "pdf",
    "docx"
}

os.makedirs(UPLOAD_FOLDER, exist_ok=True)


def allowed_file(filename):
    return (
        "." in filename and
        filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS
    )


def summarize_website(data):
    """
    Convert raw metadata into a human-readable report.
    """

    headers = data.get("http_headers", {})

    lower_headers = {k.lower() for k in headers.keys()}

    security = {
        "HTTPS Enabled":
            data.get("final_url", "").startswith("https"),

        "HSTS Header":
            "strict-transport-security" in lower_headers,

        "Content Security Policy":
            "content-security-policy" in lower_headers,

        "X-Frame-Options":
            "x-frame-options" in lower_headers,

        "X-Content-Type-Options":
            "x-content-type-options" in lower_headers,
    }

    score = 0

    for value in security.values():
        if value:
            score += 20

    if score >= 80:
        security_status = "Excellent"

    elif score >= 60:
        security_status = "Good"

    elif score >= 40:
        security_status = "Average"

    else:
        security_status = "Needs Improvement"

    return {

        "overview": {

            "title":
                data.get("title"),

            "url":
                data.get("final_url"),

            "ip_address":
                data.get("ip_address"),

            "status_code":
                data.get("status_code"),

            "response_time":
                data.get("response_time")
        },

        "metadata": {

            "description":
                data.get("description"),

            "keywords":
                data.get("keywords"),

            "language":
                data.get("language"),

            "charset":
                data.get("charset"),

            "generator":
                data.get("generator"),

            "canonical":
                data.get("canonical"),

            "favicon":
                data.get("favicon")
        },

        "contact_information": {

            "email_count":
                len(data.get("emails", [])),

            "emails":
                data.get("emails", [])[:5],

            "phone_count":
                len(data.get("phone_numbers", [])),

            "phones":
                data.get("phone_numbers", [])[:5]
        },

        "links": {

            "internal_count":
                len(data.get("internal_links", [])),

            "external_count":
                len(data.get("external_links", [])),

            "sample_internal":
                data.get("internal_links", [])[:5],

            "sample_external":
                data.get("external_links", [])[:5]
        },

        "social_media": {

            "open_graph_tags":
                len(data.get("open_graph", {})),

            "twitter_tags":
                len(data.get("twitter_cards", {}))
        },

        "security": {

            "score": score,

            "status": security_status,

            "checks": security
        },

        "http_headers": {

            "server":
                headers.get("Server", "Not Available"),

            "content_type":
                headers.get("Content-Type", "Not Available"),

            "cache_control":
                headers.get("Cache-Control", "Not Available"),

            "powered_by":
                headers.get("X-Powered-By", "Not Available")
        },

        "learning_tip": {
            "overview":
                "Provides general information about the website.",

            "metadata":
                "Metadata helps search engines and browsers understand the webpage.",

            "security":
                "Security headers help defend against common web attacks.",

            "contacts":
                "Public email addresses and phone numbers can be useful during passive OSINT investigations.",

            "links":
                "Internal links reveal the structure of the website while external links show third-party services."
        }
    }


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/analyze-website", methods=["POST"])
def website():

    data = request.get_json()

    if not data:
        return jsonify({
            "success": False,
            "message": "No request data received."
        }), 400

    url = data.get("url", "").strip()

    if not url:
        return jsonify({
            "success": False,
            "message": "Please enter a website URL."
        }), 400

    try:

        raw = analyze_website(url)

        summary = summarize_website(raw)

        return jsonify({

            "success": True,

            "summary": summary,

            "raw_data": raw

        })

    except Exception as e:

        return jsonify({

            "success": False,

            "message": str(e)

        }), 500


@app.route("/analyze-file", methods=["POST"])
def file():

    if "file" not in request.files:

        return jsonify({

            "success": False,

            "message": "No file uploaded."

        }), 400

    uploaded_file = request.files["file"]

    if uploaded_file.filename == "":

        return jsonify({

            "success": False,

            "message": "Please choose a file."

        }), 400

    if not allowed_file(uploaded_file.filename):

        return jsonify({

            "success": False,

            "message": "Unsupported file format."

        }), 400

    filename = secure_filename(uploaded_file.filename)

    filepath = os.path.join(
        app.config["UPLOAD_FOLDER"],
        filename
    )

    uploaded_file.save(filepath)

    try:

        result = analyze_file(filepath)

        if os.path.exists(filepath):
            os.remove(filepath)

        return jsonify({

            "success": True,

            "metadata": result

        })

    except Exception as e:

        if os.path.exists(filepath):
            os.remove(filepath)

        return jsonify({

            "success": False,

            "message": str(e)

        }), 500


if __name__ == "__main__":
    app.run(debug=True)