
import os
import tempfile
from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from analyzer import analyze_apk

app = FastAPI(title="MODRIX X Engine")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)

MAX_SIZE = 200 * 1024 * 1024

@app.get("/")
def home():
    return {
        "name": "MODRIX X Engine",
        "status": "online"
    }

@app.post("/analyze")
async def analyze(file: UploadFile = File(...)):
    if not file.filename.lower().endswith(".apk"):
        raise HTTPException(400, "APK files only")

    temp_path = None
    size = 0

    try:
        with tempfile.NamedTemporaryFile(
            suffix=".apk", delete=False
        ) as temp:
            temp_path = temp.name

            while True:
                chunk = await file.read(1024 * 1024)
                if not chunk:
                    break

                size += len(chunk)

                if size > MAX_SIZE:
                    raise HTTPException(
                        413, "APK exceeds 200 MB"
                    )

                temp.write(chunk)

        if size == 0:
            raise HTTPException(400, "Empty APK")

        results = analyze_apk(temp_path)

        return {
            "status": "success",
            "filename": file.filename,
            "total": len(results),
            "results": results
        }

    except HTTPException:
        raise

    except Exception:
        raise HTTPException(
            422, "APK analysis failed"
        )

    finally:
        await file.close()

        if temp_path and os.path.exists(temp_path):
            os.remove(temp_path)
