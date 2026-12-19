
from androguard.misc import AnalyzeAPK

def analyze_apk(file_path):
    try:
        apk, dex_files, analysis = AnalyzeAPK(file_path)

        results = []

        for dex in dex_files:
            for cls in dex.get_classes():
                class_name = cls.get_name()

                for method in cls.get_methods():
                    name = method.get_name()
                    descriptor = method.get_descriptor()

                    results.append({
                        "className": class_name,
                        "method": name,
                        "returnType": descriptor.split(")")[-1],
                        "confidence": 0,
                        "evidence": "يحتاج إلى تصنيف دلالي"
                    })

        return results

    except Exception as error:
        raise ValueError("تعذر تحليل APK: " + str(error))
