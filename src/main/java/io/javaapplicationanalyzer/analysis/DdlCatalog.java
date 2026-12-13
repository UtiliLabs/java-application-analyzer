package io.javaapplicationanalyzer.analysis;


import io.javaapplicationanalyzer.config.Settings;
import io.javaapplicationanalyzer.model.*;
import java.io.*;
import java.util.*;
import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.Row;
import java.util.regex.*;

/**
 * 소스에 명시된 ANSI CREATE TABLE 선언만 색인한다.
 * SQL 실행, DB 접속, DML 값 수집은 하지 않는다. 불확실하거나 중복된 정의로 SELECT *를 확장하지 않는다.
 */
public final class DdlCatalog {
    private static final String ID="[A-Za-z_][A-Za-z0-9_]*";
    private static final String TABLE=ID+"(?:\\."+ID+")?";
    private static final String TEXT_TOKEN="\\x{E000}([0-9]+)\\x{E001}";
    private static final Pattern CREATE=Pattern.compile("(?is)^CREATE\\s+TABLE\\s+("+TABLE+")\\s*\\((.*)\\)(?:\\s+COMMENT\\s*(?:=\\s*)?"+TEXT_TOKEN+")?\\s*$");
    private static final Pattern COLUMN_COMMENT=Pattern.compile("(?is)\\s+COMMENT\\s+"+TEXT_TOKEN+"\\s*$");
    private static final Pattern COMMENT_ON=Pattern.compile("(?is)^COMMENT\\s+ON\\s+(TABLE|COLUMN)\\s+("+TABLE+"(?:\\."+ID+")?)\\s+IS\\s+"+TEXT_TOKEN+"\\s*$");
    private static final Pattern COLUMN=Pattern.compile("(?is)^("+ID+")\\s+("+ID+")(?:\\s*\\(\\s*[0-9]{1,8}(?:\\s*,\\s*[0-9]{1,8})?\\s*\\))?(?:\\s+.*)?$");
    private static final Set<String> TYPES=new HashSet<>(Arrays.asList("CHAR","NCHAR","VARCHAR","VARCHAR2","NVARCHAR","NVARCHAR2","TEXT","CLOB","NCLOB","BLOB","BINARY","VARBINARY","BYTEA","SMALLINT","INTEGER","INT","BIGINT","TINYINT","NUMBER","NUMERIC","DECIMAL","FLOAT","REAL","DOUBLE","BOOLEAN","BOOL","BIT","DATE","TIME","TIMESTAMP","UUID"));
    private static final Set<String> TABLE_CONSTRAINTS=new HashSet<>(Arrays.asList("PRIMARY","FOREIGN","UNIQUE","CHECK","CONSTRAINT"));
    private final Settings settings;
    private final ProjectStructure sharedProject;
    private final Map<String,List<Definition>> definitions=new TreeMap<>();
    private static final class Definition {
        final String table,path,module;
        final SourceFile.Scope scope;
        final int line;
        final Map<String,String> columns;
        final Map<String,String> columnNames=new HashMap<>();
        final Map<String,Map<String,Set<String>>> descriptions=new LinkedHashMap<>();
        Definition(String table,String path,String module,int line,Map<String,String> columns){
            this.table=table;this.path=path;this.module=module;this.line=line;this.columns=columns;this.scope=SourceFile.Scope.forPath(path);
            columns.keySet().forEach(name->columnNames.merge(canonical(name),name,(first,second)->""));
        }
        void describe(String name,String value,String source){
            if(!value.isEmpty())descriptions.computeIfAbsent(name,k->new LinkedHashMap<>())
                    .computeIfAbsent(value,key->new LinkedHashSet<>()).add(source);
        }
    }
    private static final class Statement {
        final String text;
        final int line;
        final List<String> strings;
        Statement(String text,int line,List<String> strings){this.text=text;this.line=line;this.strings=strings;}
        String description(String index){
            if(index==null||index.length()>8)return "";
            int at=Integer.parseInt(index);
            return at<strings.size()?strings.get(at):"";
        }
    }
    private static final class CommentOn {
        final SourceFile file;
        final Statement statement;
        final String table,column,module,value;
        CommentOn(SourceFile file,Statement statement,String table,String column,String module,String value){
            this.file=file;this.statement=statement;this.table=table;this.column=column;this.module=module;this.value=value;
        }
    }
    /** 실행별 독립 DDL 카탈로그이다. */
    public DdlCatalog(Settings settings){this(settings,null);}
    public DdlCatalog(Settings settings,ProjectStructure project){this.settings=Objects.requireNonNull(settings);this.sharedProject=project;}
    /** 읽기 상한과 문자셋을 적용하고 정의의 원천을 유지한다. */
    List<SemanticEntry> analyzeSemantic(Inventory inventory,List<Diagnostic> diagnostics){definitions.clear();List<CommentOn> descriptions=new ArrayList<>();ProjectStructure project=sharedProject;if(project==null){project=new ProjectStructure(settings);project.analyzeSemantic(inventory,new ArrayList<>());}long total=0;for(SourceFile f:inventory.files){if(!f.kind.equals("SQL"))continue;
        if((total+=f.bytes)>16L*1024*1024){diagnostics.add(new Diagnostic("DDL_LIMIT",f.relativePath,Confidence.PARTIAL,"DDL 누적 크기 상한","범위를 분리하세요."));continue;}
        try{for(Statement statement:statements(read(f))){
                String text=statement.text.trim();
                String module=project.modulePath(f.relativePath);
                Matcher description=COMMENT_ON.matcher(text);
                if(description.matches()){
                    boolean column=description.group(1).equalsIgnoreCase("COLUMN");
                    String target=description.group(2);
                    int dot=target.lastIndexOf('.');
                    if(column&&dot<0||!column&&!target.matches(TABLE)){note(diagnostics,f,"DDL 설명의 대상 범위 미해결");continue;}
                    descriptions.add(new CommentOn(f,statement,column?target.substring(0,dot):target,column?target.substring(dot+1):"",
                            module,statement.description(description.group(3))));
                    continue;
                }
                Matcher matcher=CREATE.matcher(text);
                if(!matcher.matches()||matcher.group(1).contains("__QUOTED__")){if(!text.isEmpty())note(diagnostics,f,"독립 SQL 파일의 미지원 문장 또는 CREATE TABLE 문법 / 라인 "+statement.line);continue;}
                Map<String,String> inline=new LinkedHashMap<>();
                Map<String,String> columns=columns(matcher.group(2),statement,inline);
                if(columns==null){note(diagnostics,f,"컬럼/테이블 제약 문법 미해결");continue;}
                Definition def=new Definition(matcher.group(1),f.relativePath,module,statement.line,columns);
                String source=f.relativePath+":"+statement.line;
                def.describe("",statement.description(matcher.group(3)),source);
                inline.forEach((column,value)->def.describe(column,value,source));
                definitions.computeIfAbsent(canonical(def.table),k->new ArrayList<>()).add(def);}
        }catch(java.util.concurrent.CancellationException cancelled){throw cancelled;}catch(IOException|RuntimeException e){note(diagnostics,f,"DDL 읽기/토큰화 실패");}}
        for(CommentOn description:descriptions){
            List<Definition> matches=definitions(description.table,description.module,description.file.scope);
            String column=matches.size()==1?column(matches.get(0),description.column):null;
            if(column!=null)matches.get(0).describe(column,description.value,description.file.relativePath+":"+description.statement.line);
            else note(diagnostics,description.file,"DDL 설명의 대상 선언 미확정 / 라인 "+description.statement.line);
        }
        List<SemanticEntry> rows=new ArrayList<>();
        for(List<Definition> defs:definitions.values())for(Definition d:defs){
            SemanticEntry row=new SemanticEntry(StableId.of("DDL",d.path,d.table,Integer.toString(d.line)),"UNLINKED","DB·SQL");
            row.sourceModule=d.module;
            row.sourceScope=d.scope;
            row.evidence(d.path,d.path+":"+d.line);
            row.confidence(Confidence.PARTIAL);
            row.put("CONTEXT","DDL CREATE TABLE 선언: "+d.table+" / 실제 DB 스키마 미확인");
            addDescriptions(row,d,"");
            for(Map.Entry<String,String> column:d.columns.entrySet()){
                row.add("DB_MAPPING",d.table+"."+column.getKey()+" / DDL 타입 "+column.getValue());
                addDescriptions(row,d,column.getKey());
            }
            if(defs.stream().filter(x->x.module.equals(d.module)&&x.scope==d.scope).count()>1)row.add("DIAGNOSTICS","동일 테이블 복수 DDL 정의 — 자동 확장 불가");
            rows.add(row);
        }
        return rows;
    }
    private static void addDescriptions(SemanticEntry row,Definition definition,String column){
        Map<String,Set<String>> descriptions=definition.descriptions.getOrDefault(column,Collections.emptyMap());
        String target=column.isEmpty()?definition.table:definition.table+"."+column;
        descriptions.forEach((value,sources)->row.add("DB_MAPPING",target+" / DDL 설명 "+value+" / "+String.join(", ",sources)));
        if(descriptions.size()>1)row.add("DIAGNOSTICS",target+" / DDL 설명 불일치");
    }
    private static String canonical(String name){return name.toUpperCase(Locale.ROOT);}
    private List<Definition> definitions(String table,String module,SourceFile.Scope scope){
        return definitions.getOrDefault(canonical(table),Collections.emptyList()).stream()
                .filter(definition->definition.module.equals(module)&&definition.scope==scope).collect(java.util.stream.Collectors.toList());
    }
    boolean declaresColumn(String module,SourceFile.Scope scope,String qualified){
        int dot=qualified.lastIndexOf('.');
        if(dot<0)return false;
        List<Definition> candidates=definitions(qualified.substring(0,dot),module,scope);
        return candidates.size()==1&&column(candidates.get(0),qualified.substring(dot+1))!=null;
    }
    private static String column(Definition definition,String name){
        if(name.isEmpty())return "";
        String resolved=definition.columnNames.get(canonical(name));
        return resolved==null||resolved.isEmpty()?null:resolved;
    }
    /** SQL의 명시 테이블·컬럼에 동일 모듈의 단일 DDL 정의만 연결한다. */
    void enrichSemantic(List<SemanticEntry> sqlRows){
        for(SemanticEntry row:sqlRows){
            Set<String> tables=new LinkedHashSet<>(), candidates=new LinkedHashSet<>(), columns=new LinkedHashSet<>();
            for(SqlFact fact:row.sqlFacts){
                for(SqlFact.TableUse use:fact.tables)tables.add(canonical(use.table));
                for(SqlFact.ColumnUse use:fact.columns)columns.add(canonical(use.column));
                if(fact.condition.isEmpty()&&!fact.simpleStarTable.isEmpty())candidates.add(canonical(fact.simpleStarTable));
            }
            for(String table:tables){
                List<Definition> definitionsInModule=definitions(table,row.sourceModule,row.sourceScope);
                boolean expand=tables.size()==1&&candidates.contains(table);
                if(definitionsInModule.size()!=1){
                    if(definitionsInModule.size()>1&&expand)row.add("DIAGNOSTICS","동일 테이블 DDL 복수 정의 — SELECT * 미확인 유지");
                    continue;
                }
                Definition definition=definitionsInModule.get(0);
                String location=definition.path+":"+definition.line;
                addDescriptions(row,definition,"");
                if(expand){
                    row.sqlFacts.replaceAll(fact->fact.condition.isEmpty()&&!fact.simpleStarTable.isEmpty()
                            &&canonical(fact.simpleStarTable).equals(table)?fact.withDdlStar(definition.columns.keySet(),location):fact);
                    for(Map.Entry<String,String> column:definition.columns.entrySet()){
                        row.add("DB_READ",table+"."+column.getKey()+" / DDL 기반 SELECT * 조회 후보 / "+column.getValue()+" / "+location);
                        addDescriptions(row,definition,column.getKey());
                    }
                    row.evidence(definition.path,location);
                    row.add("DIAGNOSTICS","SELECT * DDL 선언 기반 확장 후보; 실제 DB·뷰·스키마 및 런타임 미확인");
                }else for(String qualified:columns){
                    if(!qualified.startsWith(table+"."))continue;
                    String name=column(definition,qualified.substring(table.length()+1));
                    if(name!=null)addDescriptions(row,definition,name);
                }
            }
        }
    }
    /** 문장 분리 시 주석과 문자열을 마스킹하여 값이나 가짜 DDL을 해석하지 않는다. */
    private static List<Statement> statements(String text){List<Statement> out=new ArrayList<>();StringBuilder b=new StringBuilder();StringBuilder value=new StringBuilder();List<String> strings=new ArrayList<>();int line=1,start=1;char quote=0;boolean lineComment=false,blockComment=false,hasContent=false;
        for(int i=0;i<text.length();i++){char c=text.charAt(i),next=i+1<text.length()?text.charAt(i+1):0;if(c=='\n')line++;
            if(lineComment){if(c=='\n'){lineComment=false;b.append(' ');}continue;}
            if(blockComment){if(c=='/'&&next=='*')throw new IllegalArgumentException("nested comment unsupported");if(c=='*'&&next=='/'){blockComment=false;i++;b.append(' ');}continue;}
            if(quote!=0){
                if(c==quote){
                    if(next==quote){if(quote=='\''&&value.length()<=200)value.append(c);i++;continue;}
                    if(quote=='\''){
                        b.append(' ').append((char)0xE000).append(strings.size()).append((char)0xE001).append(' ');
                        strings.add(JavaAnalysisSession.safeDescription(value.toString()));
                    }
                    quote=0;value.setLength(0);
                }else if(c=='\\'&&next!=0){if(next=='\n')line++;if(quote=='\''&&value.length()<=200)value.append(next);i++;}
                else if(quote=='\''&&value.length()<=200)value.append(c);
                if(b.length()>262144)throw new IllegalArgumentException("DDL statement limit");
                continue;
            }
            if(c=='$'||c=='['||c==']')throw new IllegalArgumentException("unsupported quoted SQL dialect");if(c=='-'&&next=='-'){lineComment=true;i++;continue;}if(c=='/'&&next=='*'){blockComment=true;i++;continue;}
            if(c==0xE000||c==0xE001)throw new IllegalArgumentException("reserved DDL token");
            if(c=='\''||c=='"'||c=='`'){quote=c;if(c!='\'')b.append(" __QUOTED__ ");continue;}
            if(c==';'){if(b.length()>0)out.add(new Statement(b.toString(),start,strings));b.setLength(0);strings=new ArrayList<>();start=line;hasContent=false;continue;}
            if(!hasContent&&!Character.isWhitespace(c)){start=line;hasContent=true;}
            b.append(c);if(b.length()>262144)throw new IllegalArgumentException("DDL statement limit");
        }if(quote!=0||blockComment)throw new IllegalArgumentException("unclosed SQL");if(b.length()>0)out.add(new Statement(b.toString(),start,strings));return out;
    }
    /** 컬럼 선언은 괄호 깊이를 보존하며 콤마로 분리한다. 제약식이나 기본값은 출력하지 않는다. */
    private static Map<String,String> columns(String content,Statement statement,Map<String,String> inline){Map<String,String> out=new LinkedHashMap<>();int level=0,start=0;List<String> items=new ArrayList<>();for(int i=0;i<content.length();i++){char c=content.charAt(i);if(c=='(')level++;else if(c==')'){if(--level<0)return null;}else if(c==','&&level==0){items.add(content.substring(start,i));start=i+1;}if(level>32)return null;}if(level!=0)return null;items.add(content.substring(start));if(items.size()>10000)return null;
        for(String item:items){
            String value=item.trim();
            String first=value.split("\\s+",2)[0].toUpperCase(Locale.ROOT);
            if(TABLE_CONSTRAINTS.contains(first))continue;
            Matcher m=COLUMN.matcher(value);
            if(!m.matches()||m.group(1).equals("__QUOTED__")||!TYPES.contains(m.group(2).toUpperCase(Locale.ROOT))
                    ||out.put(m.group(1),m.group(2).toUpperCase(Locale.ROOT))!=null)return null;
            Matcher comment=COLUMN_COMMENT.matcher(value);
            if(comment.find())inline.put(m.group(1),statement.description(comment.group(1)));
        }
        return out.isEmpty()?null:out;
    }
    private String read(SourceFile f)throws IOException{try(InputStream in=f.open();ByteArrayOutputStream out=new ByteArrayOutputStream()){byte[] b=new byte[8192];int n;while((n=in.read(b))!=-1){if(out.size()+n>settings.maxFileBytes)throw new IOException("limit");out.write(b,0,n);}String text=settings.decode(out.toByteArray(),f.relativePath);return text.startsWith("\uFEFF")?text.substring(1):text;}}
    private static void note(List<Diagnostic> diagnostics,SourceFile f,String reason){diagnostics.add(new Diagnostic("DDL_PARTIAL",f.relativePath,Confidence.PARTIAL,reason,"지원 DDL 및 실제 DB 스키마를 직접 확인하세요."));}

    public List<Row> analyze(Inventory inventory,List<Diagnostic> diagnostics){return new SemanticGraph(analyzeSemantic(inventory,diagnostics)).project();}

    public void enrich(List<Row> sqlRows){LegacyRowBridge bridge=new LegacyRowBridge();enrichSemantic(bridge.importRows(sqlRows));bridge.sync();}
}
