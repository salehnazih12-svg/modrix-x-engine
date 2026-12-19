
from androguard.misc import AnalyzeAPK


def analyze_apk(file_path):
    results = []
    seen = set()

    try:
        apk, dex_files, analysis = AnalyzeAPK(file_path)

        for dex in dex_files:

            # دعم واجهة Androguard الحديثة
            if hasattr(dex, "get_methods"):
                for method in dex.get_methods():
                    class_name = str(
                        getattr(method, "class_name", "")
                    )
                    method_name = str(
                        getattr(method, "name", "")
                    )
                    descriptor = str(
                        getattr(method, "proto", "")
                    )

                    if not method_name:
                        continue

                    return_type = (
                        descriptor.rsplit(")", 1)[-1]
                        if ")" in descriptor else "Unknown"
                    )

                    key = (class_name, method_name, descriptor)
                    if key in seen:
                        continue
                    seen.add(key)

                    results.append({
                        "className": class_name,
                        "method": method_name,
                        "returnType": return_type,
                        "confidence": None,
                        "evidence": "استخراج بنيوي؛ لم يُصنّف بعد"
                    })

            # دعم واجهة Androguard القديمة
            else:
                for cls in dex.get_classes():
                    class_name = cls.get_name()

                    for method in cls.get_methods():
                        method_name = method.get_name()
                        descriptor = method.get_descriptor()

                        key = (class_name, method_name, descriptor)
                        if key in seen:
                            continue
                        seen.add(key)

                        return_type = (
                            descriptor.rsplit(")", 1)[-1]
                        )

                        results.append({
                            "className": class_name,
                            "method": method_name,
                            "returnType": return_type,
                            "confidence": None,
                            "evidence": "استخراج بنيوي؛ لم يُصنّف بعد"
                        })

        return results

    except Exception as error:
        raise RuntimeError(
            "DEX extraction failed: " + str(error)
        ) from error
