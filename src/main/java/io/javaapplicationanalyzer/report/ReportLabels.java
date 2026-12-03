package io.javaapplicationanalyzer.report;

import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.Row;
import java.util.regex.Pattern;

/** 식별자는 그대로 보존하며 목록과 폴더에 표시할 이름을 제공한다. */
final class ReportLabels {
    private static final Pattern MODULE_ID=Pattern.compile("^MODULE-[0-9a-f]{64} / ");
    private ReportLabels(){}

    static String module(Row row,ReportLanguage lang){
        String path=MODULE_ID.matcher(row.get("MODULE")).replaceFirst("");
        if(path.equals("."))return lang.english()?"Root module":"루트 모듈";
        return path.isEmpty()?lang.text("미확인"):path;
    }

    static String route(Row row){
        return (row.get("METHOD")+" "+row.get("PATH")).trim();
    }

    static String title(Row row,ReportLanguage lang){
        String name=row.get("NAME_KO");
        if(!name.isEmpty()&&!name.equals("미확인"))return lang.row(row,"NAME_KO");
        String route=route(row);
        if(!route.isEmpty())return route;
        String source=row.get("ENTRY_SOURCE").split(" / ",2)[0];
        if(!source.isEmpty())return source;
        return lang.text(row.get("ROW_TYPE"));
    }
}
