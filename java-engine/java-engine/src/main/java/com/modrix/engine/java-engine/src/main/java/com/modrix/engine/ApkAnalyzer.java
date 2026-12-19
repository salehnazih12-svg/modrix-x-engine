
package com.modrix.engine;

import jadx.api.JadxArgs;
import jadx.api.JadxDecompiler;
import jadx.api.JavaClass;
import jadx.api.JavaMethod;

import java.io.File;
import java.util.*;

public class ApkAnalyzer {

    public Map<String, Object> analyze(File apkFile) {

        List<Map<String, Object>> results = new ArrayList<>();
        Set<String> seen = new HashSet<>();

        JadxArgs args = new JadxArgs();
        args.setInputFile(apkFile);

        try (JadxDecompiler jadx = new JadxDecompiler(args)) {

            jadx.load();

            for (JavaClass cls : jadx.getClasses()) {

                String className = cls.getFullName();

                for (JavaMethod method : cls.getMethods()) {

                    String methodName = method.getName();
                    String signature = method.getMethodNode()
                            .getMethodInfo()
                            .getShortId();

                    String key = className + "|" + signature;

                    if (!seen.add(key)) {
                        continue;
                    }

                    Map<String, Object> item = new LinkedHashMap<>();

                    item.put("className", className);
                    item.put("method", methodName);
                    item.put("descriptor", signature);
                    item.put("returnType", "راجع التوقيع الأصلي");
                    item.put("confidence", null);
                    item.put("evidence", "استخراج بنيوي بواسطة JADX");

                    results.add(item);

                    if (results.size() >= 50000) {
                        break;
                    }
                }

                if (results.size() >= 50000) {
                    break;
                }
            }
        }

        Map<String, Object> response = new LinkedHashMap<>();
        response.put("status", "success");
        response.put("total", results.size());
        response.put("results", results);

        return response;
    }
}
