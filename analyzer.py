
from androguard.core.apk import APK
from androguard.core.dex import DEX
import logging

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("MODRIX-X")

MAX_RESULTS = 100000

def get_return_type(descriptor):
    if ")" not in descriptor:
        return "Unknown"

    value = descriptor.rsplit(")", 1)[-1]

    types = {
        "Z": "Boolean",
        "V": "Void",
        "I": "Int",
        "J": "Long",
        "F": "Float",
        "D": "Double",
        "B": "Byte",
        "C": "Char",
        "S": "Short"
    }

    return types.get(value, value or "Unknown")


def analyze_apk(file_path):
    results = []
    seen = set()

    try:
        log.info("Opening APK")
        apk = APK(file_path)

        dex_files = apk.get_all_dex()

        if not dex_files:
            raise ValueError("No DEX files found")

        log.info("Found %s DEX files", len(dex_files))

        for dex_index, dex_data in enumerate(dex_files):
            log.info("Reading DEX %s", dex_index)

            dex = DEX(dex_data)

            for cls in dex.get_classes():
                try:
                    class_name = cls.get_name()

                    for method in cls.get_methods():
                        try:
                            name = method.get_name()
                            descriptor = method.get_descriptor()

                            key = (class_name, name, descriptor)

                            if key in seen:
                                continue

                            seen.add(key)

                            results.append({
                                "className": class_name,
                                "method": name,
                                "returnType": get_return_type(
                                    descriptor
                                ),
                                "descriptor": descriptor,
                                "dexIndex": dex_index,
                                "confidence": None,
                                "evidence": "استخراج مباشر من DEX"
                            })

                            if len(results) >= MAX_RESULTS:
                                log.warning("Result limit reached")
                                return results

                        except Exception:
                            continue

                except Exception:
                    continue

        log.info("Extraction completed: %s methods", len(results))
        return results

    except Exception:
        log.exception("APK extraction failed")
        raise RuntimeError("APK/DEX extraction failed")
