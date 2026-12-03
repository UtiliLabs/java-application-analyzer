package io.javaapplicationanalyzer.model;

import java.util.*;
import static io.javaapplicationanalyzer.report.Json.object;

/** 병합 전 각 로컬 API 명세의 전송 구조, 원본 경로 및 인증 근거를 보존한다. */
public final class SpecOperationFact {
    public static final class Field {
        public final String direction,location,path,type;
        public final boolean required;
        public Field(String direction,String location,String path,String type,boolean required){
            this.direction=direction;this.location=location;this.path=path;this.type=type;this.required=required;
        }
    }

    public final String evidence,method,path;
    public final List<Field> fields;
    public final Set<String> responseStatuses;
    public final SpecSecurity security;

    public SpecOperationFact(String evidence,String method,String path,Collection<Field> fields,Collection<String> responseStatuses,SpecSecurity security){
        this.evidence=evidence;this.method=method;this.path=path;this.fields=FrozenValues.list(fields);
        this.responseStatuses=FrozenValues.set(responseStatuses);this.security=Objects.requireNonNull(security);
    }

    public static List<Object> json(Collection<SpecOperationFact> declarations){
        List<Object> result=new ArrayList<>();
        for(SpecOperationFact fact:declarations){
            List<Object> fields=new ArrayList<>();
            for(Field field:fact.fields)
                fields.add(object("direction",field.direction,"location",field.location,"name",field.path,"type",field.type,"required",field.required));
            result.add(object("evidence",fact.evidence,"method",fact.method,"path",fact.path,
                    "fields",fields,"responseStatuses",fact.responseStatuses,"security",fact.security.json()));
        }
        return result;
    }
}
