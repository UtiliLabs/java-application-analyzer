package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.model.WireShape;
import io.javaapplicationanalyzer.model.WireShape.Constraint;
import io.javaapplicationanalyzer.model.WireShape.Limit;
import java.math.*;
import java.util.*;
import java.util.function.Function;

/** 명세와 소스의 검증 가능한 전송 제약을 교집합으로 사용한다. */
final class SpecConstraints {
    final WireShape shape;
    final boolean complete;
    final boolean impossible;

    private SpecConstraints(WireShape shape,boolean complete){this(shape,complete,false);}
    private SpecConstraints(WireShape shape,boolean complete,boolean impossible){
        this.shape=shape;this.complete=complete;this.impossible=impossible;
    }

    static SpecConstraints read(Map<String,Object> schema,boolean protectedInput,boolean modern,
                                Function<Object,Map<String,Object>> resolve,int depth){
        return read(schema,protectedInput,modern,resolve,depth,new int[]{128});
    }

    /** 분기와 배열 항목이 같은 예산을 공유하므로 순환 참조나 중첩 조합을 무한 확장하지 않는다. */
    private static SpecConstraints read(Map<String,Object> schema,boolean protectedInput,boolean modern,
                                        Function<Object,Map<String,Object>> resolve,int depth,int[] left){
        if(depth>8||--left[0]<0)return unknown();
        if(schema.containsKey("allOf")){
            Object raw=schema.get("allOf");
            if(!(raw instanceof List)||((List<?>)raw).isEmpty()||((List<?>)raw).size()>32)return unknown();
            Map<String,Object> base=new LinkedHashMap<>(schema);
            base.remove("allOf");
            List<Map<String,Object>> branches=new ArrayList<>();
            for(Object item:(List<?>)raw){
                Map<String,Object> branch=resolve.apply(item);
                if(branch==null||branch.isEmpty())return unknown();
                branches.add(branch);
                if(branch.containsKey("type"))base.putIfAbsent("type",branch.get("type"));
            }
            SpecConstraints result=read(base,protectedInput,modern,resolve,depth+1,left);
            if(!result.complete||!Arrays.asList("integer","number","boolean","string").contains(result.shape.kind))return unknown();
            for(Map<String,Object> branch:branches){
                Map<String,Object> typed=new LinkedHashMap<>(branch);
                typed.putIfAbsent("type",result.shape.kind);
                SpecConstraints next=read(typed,protectedInput,modern,resolve,depth+1,left);
                if(!next.complete)return next;
                WireShape combined="integer".equals(next.shape.kind)?merge(next.shape,result.shape):merge(result.shape,next.shape);
                if(combined==null)return conflict();
                result=new SpecConstraints(combined,true);
            }
            return result;
        }
        if(schema.containsKey("const")){
            Object item=schema.get("const");
            if(!modern||protectedInput||item==null)return unknown();
            Object choices=schema.get("enum");
            if(schema.containsKey("enum")&&(!(choices instanceof List)||((List<?>)choices).size()>128
                    ||((List<?>)choices).stream().noneMatch(choice->equalValue(item,choice))))return conflict();
            Map<String,Object> fixed=new LinkedHashMap<>(schema);
            fixed.remove("const");
            fixed.putIfAbsent("type",item instanceof String?"string":item instanceof Boolean?"boolean":item instanceof Number?"number":"");
            fixed.put("enum",Collections.singletonList(item));
            schema=fixed;
        }
        if(depth<=8&&(schema.containsKey("oneOf")||schema.containsKey("anyOf")))
            return finiteChoice(schema,protectedInput,resolve);
        String kind=Objects.toString(schema.get("type"),"");
        if(kind.isEmpty()&&schema.containsKey("properties"))kind="object";
        if(depth>8||!Arrays.asList("integer","number","string","boolean","array","object","file").contains(kind))
            return new SpecConstraints(WireShape.unknown("명세 타입 미확정"),false);
        String format=Objects.toString(schema.get("format"),"");
        boolean supported=Arrays.asList("","int32","int64","float","double","email","date","date-time","uuid","binary","password").contains(format)
                &&Collections.disjoint(schema.keySet(),Arrays.asList("multipleOf","not","contains","prefixItems","uniqueItems","minProperties","maxProperties",
                    "unevaluatedProperties","unevaluatedItems","propertyNames","minContains","maxContains","contentSchema","$dynamicRef","$recursiveRef",
                    "dependentRequired","dependentSchemas","if","then","else","additionalProperties","patternProperties","oneOf","anyOf"));
        if(kind.equals("file")){kind="string";format="binary";}
        List<Constraint> limits=new ArrayList<>();
        List<Object> choices=new ArrayList<>();
        List<String> patterns=new ArrayList<>();
        WireShape element=null;
        try{
            if(schema.containsKey("minimum")||schema.containsKey("exclusiveMinimum"))
                bound(schema,"minimum","exclusiveMinimum",Limit.LOWER,modern,limits);
            if(schema.containsKey("maximum")||schema.containsKey("exclusiveMaximum"))
                bound(schema,"maximum","exclusiveMaximum",Limit.UPPER,modern,limits);
            String size=kind.equals("array")?"Items":"Length";
            if(schema.containsKey("min"+size)||schema.containsKey("max"+size)){
                if(!kind.equals("string")&&!kind.equals("array"))throw new IllegalArgumentException();
                BigDecimal min=schema.containsKey("min"+size)?number(schema.get("min"+size)):BigDecimal.ZERO;
                BigDecimal max=schema.containsKey("max"+size)?number(schema.get("max"+size)):null;
                if(min.intValueExact()<0||max!=null&&(max.intValueExact()<0||min.compareTo(max)>0))throw new IllegalArgumentException();
                limits.add(new Constraint(Limit.SIZE,min,max,false));
            }
            if(schema.containsKey("pattern")){
                String pattern=Objects.toString(schema.get("pattern"),"");
                if(protectedInput||!kind.equals("string")||!BoundedPatternSample.supported(pattern))supported=false;
                else patterns.add(pattern);
            }
            if(schema.containsKey("enum")){
                if(protectedInput||!(schema.get("enum") instanceof List)||((List<?>)schema.get("enum")).isEmpty()
                        ||((List<?>)schema.get("enum")).size()>128)supported=false;
                else for(Object choice:(List<?>)schema.get("enum")){
                    if(!safeValue(kind,choice)){supported=false;choices.clear();break;}
                    choices.add(choice);
                }
            }
            if(kind.equals("array")){
                SpecConstraints items=read(resolve.apply(schema.get("items")),protectedInput,modern,resolve,depth+1,left);
                element=items.shape;supported&=items.complete;
            }
        }catch(IllegalArgumentException|ArithmeticException invalid){supported=false;}
        WireShape result=WireShape.spec(kind,format,element,limits,choices,patterns);
        if(schema.containsKey("default")){
            Object declared=schema.get("default");
            boolean safe=!protectedInput&&safeValue(kind,declared);
            if(!protectedInput&&(kind.equals("integer")||kind.equals("number"))&&!safe)supported=false;
            result=result.withDefault(safe?declared:null);
        }
        return new SpecConstraints(result,supported);
    }

    private static SpecConstraints unknown(){
        return new SpecConstraints(WireShape.unknown("명세 검증 제약 미확정"),false);
    }
    private static SpecConstraints conflict(){
        return new SpecConstraints(WireShape.unknown("명세 검증 제약 충돌"),false,true);
    }

    /** 완전히 열거 가능한 스칼라 대안만 합성한다. oneOf는 값이 정확히 한 대안에 속해야 한다. */
    private static SpecConstraints finiteChoice(Map<String,Object> schema,boolean protectedInput,Function<Object,Map<String,Object>> resolve){
        SpecConstraints unknown=new SpecConstraints(WireShape.unknown("명세 대안 제약 미확정"),false);
        boolean exclusive=schema.containsKey("oneOf");
        String keyword=exclusive?"oneOf":"anyOf";
        if(protectedInput||!Arrays.asList(keyword,"type","title","description").containsAll(schema.keySet()))return unknown;
        Object candidate=schema.get(keyword);
        if(!(candidate instanceof List)||((List<?>)candidate).isEmpty()||((List<?>)candidate).size()>32)return unknown;
        String kind=Objects.toString(schema.get("type"),"");
        Map<Object,Integer> frequency=new LinkedHashMap<>();
        Map<Object,Object> original=new HashMap<>();
        for(Object branch:(List<?>)candidate){
            Map<String,Object> declaration=resolve.apply(branch);
            if(!Arrays.asList("type","enum","title","description").containsAll(declaration.keySet()))return unknown;
            String branchType=Objects.toString(declaration.get("type"),"");
            if(!Arrays.asList("string","integer","number","boolean").contains(branchType))return unknown;
            if(kind.isEmpty())kind=branchType;
            if(!kind.equals(branchType))return unknown;
            Object values=declaration.get("enum");
            if(!(values instanceof List)||((List<?>)values).isEmpty()||((List<?>)values).size()>128)return unknown;
            Set<Object> unique=new HashSet<>();
            for(Object value:(List<?>)values){
                if(!safeValue(kind,value))return unknown;
                Object normalized=value instanceof Number?number(value).stripTrailingZeros():value;
                if(unique.add(normalized)){
                    frequency.merge(normalized,1,Integer::sum);
                    original.putIfAbsent(normalized,value);
                }
                if(frequency.size()>128)return unknown;
            }
        }
        List<Object> allowed=new ArrayList<>();
        for(Map.Entry<Object,Integer> entry:frequency.entrySet())if(!exclusive||entry.getValue()==1)allowed.add(original.get(entry.getKey()));
        if(allowed.isEmpty())return new SpecConstraints(WireShape.unknown("명세 대안 제약 충돌"),false,true);
        return new SpecConstraints(WireShape.spec(kind,"",null,Collections.emptyList(),allowed,Collections.emptyList()),true);
    }

    private static BigDecimal number(Object value){
        if(!(value instanceof Number))throw new IllegalArgumentException();
        BigDecimal n=new BigDecimal(value.toString());
        if(n.precision()>40||Math.abs((long)n.scale())>100)throw new IllegalArgumentException();
        return n;
    }

    private static void bound(Map<String,Object> schema,String key,String exclusive,Limit kind,boolean modern,List<Constraint> limits){
        if(modern&&schema.containsKey(exclusive)){
            limits.add(new Constraint(kind,number(schema.get(exclusive)),null,true));
            if(schema.containsKey(key))limits.add(new Constraint(kind,number(schema.get(key)),null,false));
        }else{
            Object flag=schema.get(exclusive);
            if(flag!=null&&!(flag instanceof Boolean))throw new IllegalArgumentException();
            limits.add(new Constraint(kind,number(schema.get(key)),null,Boolean.TRUE.equals(flag)));
        }
    }

    private static boolean safeValue(String kind,Object value){
        if(kind.equals("string"))return value instanceof String&&((String)value).length()<=80
                &&((String)value).matches("[A-Za-z0-9 _.-]*")&&JavaAnalysisSession.safeDescription((String)value).equals(value);
        if(kind.equals("boolean"))return value instanceof Boolean;
        if(value instanceof Number&&(kind.equals("number")||kind.equals("integer"))){
            try{
                BigDecimal numeric=number(value);
                return !kind.equals("integer")||numeric.stripTrailingZeros().scale()<=0;
            }catch(IllegalArgumentException ex){return false;}
        }
        return false;
    }

    WireShape combine(WireShape source){
        if(!complete)return null;
        return merge(source,shape);
    }
    boolean same(SpecConstraints other){
        return complete&&other.complete&&key(shape).equals(key(other.shape));
    }
    boolean requiresSynthesis(){
        return !complete||!shape.constraints.isEmpty()||!shape.options.isEmpty()||!shape.safePatterns.isEmpty()||!shape.format.isEmpty()||shape.element!=null;
    }
    private static List<Object> key(WireShape value){
        List<Object> limits=new ArrayList<>();
        for(Constraint limit:value.constraints)limits.add(Arrays.asList(limit.kind,limit.value,limit.maximum,limit.exclusive));
        return Arrays.asList(value.kind,value.format,value.options,value.safePatterns,limits,
                value.element==null?null:key(value.element),value.defaultDeclared,value.defaultValue);
    }

    private static WireShape merge(WireShape source,WireShape spec){
        if(source==null||source.kind.isEmpty())return spec;
        if(spec.kind.isEmpty()||!source.kind.equals(spec.kind)&&!(source.kind.equals("integer")&&spec.kind.equals("number")))return null;
        boolean integral=source.kind.equals("integer");
        if(!source.format.isEmpty()&&!spec.format.isEmpty()&&!source.format.equals(spec.format)
                &&!(integral&&Arrays.asList("int32","int64").contains(spec.format)
                     ||source.kind.equals("number")&&Arrays.asList("float","double").contains(spec.format)))return null;
        List<Object> common=source.options.isEmpty()?spec.options:source.options;
        if(!source.options.isEmpty()&&!spec.options.isEmpty()){
            common=new ArrayList<>();
            for(Object value:source.options)if(spec.options.stream().anyMatch(option->equalValue(option,value)))common.add(value);
            if(common.isEmpty())return null;
        }
        WireShape items=spec.element==null?source.element:merge(source.element,spec.element);
        if(spec.element!=null&&items==null)return null;
        WireShape combined=source.combine(spec,items,common);
        // Java의 더 좁은 숫자 범위는 명세의 넓은 format 때문에 풀리지 않게 한다.
        if(integral&&"int32".equals(source.format)&&"int64".equals(spec.format)){
            List<Constraint> limits=new ArrayList<>(combined.constraints);
            limits.add(new Constraint(Limit.LOWER,BigDecimal.valueOf(Integer.MIN_VALUE),null,false));
            limits.add(new Constraint(Limit.UPPER,BigDecimal.valueOf(Integer.MAX_VALUE),null,false));
            combined=combined.constrained(limits);
        }
        return combined;
    }

    private static boolean equalValue(Object left,Object right){
        if(!(left instanceof Number)||!(right instanceof Number))return Objects.equals(left,right);
        try{return number(left).compareTo(number(right))==0;}
        catch(IllegalArgumentException invalid){return false;}
    }

    static Object sample(WireShape shape,Object preferred){
        if(shape==null||preferred==null)return null;
        if(accepts(shape,preferred))return preferred;
        for(Object option:shape.options)if(accepts(shape,option))return option;
        if(!shape.options.isEmpty())return null;
        int min=0,max=256;
        for(Constraint limit:shape.constraints)if(limit.kind==Limit.NON_EMPTY||limit.kind==Limit.SIZE){
            min=Math.max(min,limit.value==null?1:limit.value.intValue());
            if(limit.maximum!=null)max=Math.min(max,limit.maximum.intValue());
        }
        if(min>max)return null;
        Object value=null;
        switch(shape.kind){
            case "integer":case "number":
                if(preferred instanceof Number&&!safeValue("number",preferred))return null;
                value=numeric(shape,preferred);break;
            case "boolean":
                value=Boolean.FALSE.equals(preferred);break;
            case "string":
                List<String> values=new ArrayList<>();
                for(String pattern:shape.safePatterns){
                    for(int size=min;size<=Math.min(max,min+8);size++){
                        String text=BoundedPatternSample.generate(pattern,size,max);
                        if(text!=null)values.add(text);
                    }
                }
                switch(shape.format){
                    case "email":values.add("user@example.com");break;
                    case "date":values.add("2000-01-01");break;
                    case "date-time":values.add("2000-01-01T00:00:00Z");break;
                    case "uuid":values.add("00000000-0000-4000-8000-000000000001");break;
                    case "":values.add(String.join("",Collections.nCopies(Math.max(min,Math.min(max,6)),"x")));break;
                    default:break;
                }
                for(String text:values)if(accepts(shape,text))return text;
                break;
            case "array":
                if(!(preferred instanceof List)||shape.element==null)return null;
                List<?> previous=(List<?>)preferred;
                List<Object> items=new ArrayList<>();
                int count=Math.max(min,Math.min(max,previous.size()));
                for(int i=0;i<count;i++){
                    Object seed=previous.isEmpty()?seed(shape.element):previous.get(Math.min(i,previous.size()-1));
                    Object item=sample(shape.element,seed);if(item==null)return null;
                    items.add(item);
                }
                value=items;break;
            default:break;
        }
        return value!=null&&accepts(shape,value)?value:null;
    }

    private static Object seed(WireShape shape){
        switch(shape.kind){
            case "boolean":return true;
            case "integer":case "number":return BigDecimal.ONE;
            case "array":return Collections.emptyList();
            case "string":return "sample";
            default:return null;
        }
    }
    private static Object numeric(WireShape shape,Object preferred){
        BigDecimal lo=null,hi=null;
        boolean integral=shape.kind.equals("integer");
        BigDecimal step=integral?BigDecimal.ONE:new BigDecimal("0.000000001");
        for(Constraint limit:shape.constraints){
            BigDecimal v=limit.value;
            if(limit.kind==Limit.LOWER){
                BigDecimal start=integral?v.setScale(0,RoundingMode.CEILING):v;
                if(limit.exclusive&&start.compareTo(v)==0)start=start.add(step);
                if(lo==null||lo.compareTo(start)<0)lo=start;
            }else if(limit.kind==Limit.UPPER){
                BigDecimal end=integral?v.setScale(0,RoundingMode.FLOOR):v;
                if(limit.exclusive&&end.compareTo(v)==0)end=end.subtract(step);
                if(hi==null||hi.compareTo(end)>0)hi=end;
            }
        }
        BigDecimal value=preferred instanceof Number?number(preferred):BigDecimal.ONE;
        if(lo!=null&&value.compareTo(lo)<0)value=lo;
        if(hi!=null&&value.compareTo(hi)>0)value=hi;
        return value;
    }

    static boolean accepts(WireShape shape,Object value){
        if(value==null||!shape.options.isEmpty()&&shape.options.stream().noneMatch(option->equalValue(option,value)))return false;
        int size=0;BigDecimal numeric=null;
        switch(shape.kind){
            case "integer":case "number":
                if(!(value instanceof Number))return false;
                try{
                    numeric=number(value);
                    if(shape.kind.equals("integer"))numeric.toBigIntegerExact();
                    if(shape.format.equals("int32"))numeric.intValueExact();
                    if(shape.format.equals("int64"))numeric.longValueExact();
                }catch(IllegalArgumentException|ArithmeticException ex){return false;}
                break;
            case "string":
                if(!(value instanceof String))return false;
                String text=(String)value;size=text.codePointCount(0,text.length());
                if(shape.safePatterns.stream().anyMatch(pattern->!BoundedPatternSample.matches(pattern,text)))return false;
                if(!format(shape.format,text))return false;
                break;
            case "array":
                if(!(value instanceof List)||shape.element==null)return false;
                List<?> elements=(List<?>)value;size=elements.size();
                if(size>256||elements.stream().anyMatch(e->!accepts(shape.element,e)))return false;
                break;
            case "boolean":if(!(value instanceof Boolean))return false;break;
            case "object":if(!(value instanceof Map))return false;size=((Map<?,?>)value).size();break;
            default:return false;
        }
        for(Constraint limit:shape.constraints)switch(limit.kind){
            case LOWER:case UPPER:
                if(numeric==null)return false;
                int c=numeric.compareTo(limit.value);
                if(c==0&&limit.exclusive||limit.kind==Limit.LOWER&&c<0||limit.kind==Limit.UPPER&&c>0)return false;
                break;
            case SIZE:case NON_EMPTY:
                if(size<(limit.value==null?1:limit.value.intValue())||limit.maximum!=null&&size>limit.maximum.intValue())return false;
                break;
            case EMAIL:if(!format("email",value.toString()))return false;break;
            case TRUE:case FALSE:if(!Boolean.valueOf(limit.kind==Limit.TRUE).equals(value))return false;break;
            default:break;
        }
        return true;
    }
    private static boolean format(String format,String value){
        try{
            switch(format){
                case "email":return value.matches("[A-Za-z0-9._+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}");
                case "date":java.time.LocalDate.parse(value);return true;
                case "date-time":java.time.OffsetDateTime.parse(value);return true;
                case "uuid":return value.matches("[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}");
                case "":return true;
                default:return false;
            }
        }catch(java.time.DateTimeException invalid){return false;}
    }
}
