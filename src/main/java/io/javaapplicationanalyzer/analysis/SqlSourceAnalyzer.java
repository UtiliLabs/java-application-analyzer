package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.model.*;
import io.javaapplicationanalyzer.config.Settings;

import java.io.*;
import java.util.*;
import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.Row;
import java.util.regex.*;
import javax.xml.XMLConstants;
import javax.xml.parsers.*;
import org.w3c.dom.*;
import org.xml.sax.InputSource;
import org.xml.sax.helpers.DefaultHandler;

/** 제한된 정적 MyBatis SQL 분석기. 지원 문법 전체가 일치하는 경우만 테이블·컬럼을 기록한다. */
public final class SqlSourceAnalyzer {
    static final String STORAGE_RULE="PRIVACY_STORAGE";
    private final Settings settings;
    private ProjectStructure project;
    private final DdlCatalog sharedDdl;
    private final SqlRuleCoverage xmlRuleCoverage=new SqlRuleCoverage();
    Map<String,RuleScopeProof> xmlRuleProofs(Inventory inventory){return xmlRuleCoverage.proofs("XML_MAPPER_DECLARATIONS",inventory.diagnostics.stream().noneMatch(d->d.confidence==Confidence.PARTIAL||d.confidence==Confidence.UNRESOLVED||d.confidence==Confidence.UNSUPPORTED));}
    public SqlSourceAnalyzer(){this(Settings.defaults());}
    /** Java 분석과 동일한 유효 정책을 이용한다. */
    public SqlSourceAnalyzer(Settings settings){this(settings,null);}
    /** CLI와 Java 분석기가 준비한 모듈 경계를 공유한다. */
    public SqlSourceAnalyzer(Settings settings,ProjectStructure project){this(settings,project,null);}
    SqlSourceAnalyzer(Settings settings,ProjectStructure project,DdlCatalog ddl){this.settings=Objects.requireNonNull(settings);this.project=project;this.sharedDdl=ddl;}
    private static final String IDENT="[A-Za-z_][A-Za-z0-9_]*";
    private static final String TABLE=IDENT+"(?:\\."+IDENT+")?";
    private static final String COLS=IDENT+"(?:\\s*,\\s*"+IDENT+")*";
    private static final String BIND="(?:#\\{[A-Za-z_][A-Za-z0-9_.]*\\}|\\?)";
    private static final String VALUE="(?:"+BIND+"|"+Pattern.quote(SqlLexicalInput.STRING)+"|"+Pattern.quote(SqlLexicalInput.NUMBER)+"|NULL|TRUE|FALSE)";
    private static final String COND=IDENT+"\\s*=\\s*"+VALUE;
    private static final String CONDITIONS=COND+"(?:\\s+AND\\s+"+COND+")*";
    private static final Pattern SELECT=Pattern.compile("(?i)^SELECT ("+COLS+"|\\*) FROM ("+TABLE+")(?: WHERE ("+CONDITIONS+"))?$" );
    private static final Pattern simpleUpdate=Pattern.compile("(?i)^UPDATE ("+TABLE+") SET ("+COND+"(?:\\s*,\\s*"+COND+")*)(?: WHERE ("+CONDITIONS+"))?$");
    /** 단순 정적 쿼리와 근거를 API와 별도로 수집한다. 동적 SQL은 진단으로 남긴다. */
    List<SemanticEntry> analyzeSemantic(Inventory inventory,List<Diagnostic> diagnostics){
        xmlRuleCoverage.reset();List<SemanticEntry> rows=new ArrayList<>();MapperDataSources dataSources=new MapperDataSources(settings.maxPathsPerEntry);
        if(project==null){project=new ProjectStructure(settings);project.analyzeSemantic(inventory,new ArrayList<>());}
        DdlCatalog ddl=sharedDdl;
        if(ddl==null){ddl=new DdlCatalog(settings,project);ddl.analyzeSemantic(inventory,new ArrayList<>());}
        for(SourceFile f:inventory.files)if(f.kind.equals("XML")){
            try{parse(f,rows,dataSources,ddl);}
            catch(java.util.concurrent.CancellationException cancelled){throw cancelled;}
            catch(IOException|RuntimeException|org.xml.sax.SAXException|ParserConfigurationException e){
                xmlRuleCoverage.incompleteAll();
                diagnostics.add(new Diagnostic("SQL_XML_PARTIAL",f.relativePath,Confidence.PARTIAL,"SQL XML 안전 파싱 또는 문법 제한","원본 수정 없이 XML 및 동적 SQL을 수동 확인하세요."));
            }
        }
        dataSources.bind(rows);
        return rows;
    }
    private static boolean executionReached(SemanticEntry api,SemanticEntry sql){
        if(sql.sqlCallSite)return api.reachedSql.contains(sql.id);
        if(!sql.sqlMethodKey.isEmpty())return api.reachedContracts.contains(sql.sqlMethodKey);
        return !sql.sqlLinkName.isEmpty()&&api.reachedContracts.contains(StableId.of("SQL_CONTRACT",sql.sourceModule,sql.sourceScope.name(),sql.sqlLinkName));
    }
    /** XML namespace/id와 타입 기반 호출 후보가 정확히 일치할 때만 API에 후보 정보를 복제한다. */
    void linkSemantic(List<SemanticEntry> javaRows,List<SemanticEntry> sqlRows){linkSemantic(javaRows,sqlRows,null,false);}
    void linkSemantic(List<SemanticEntry> javaRows,List<SemanticEntry> sqlRows,ObjectAccessRuleCoverage objectAccess,boolean sqlScopeComplete){
        Map<String,List<SemanticEntry>> index=new HashMap<>(),methods=new HashMap<>();
        for(SemanticEntry sql:sqlRows){
            if(!sql.sqlMethodKey.isEmpty())methods.computeIfAbsent(sql.sqlMethodKey,k->new ArrayList<>()).add(sql);
            if(!sql.sqlLinkName.isEmpty())index.computeIfAbsent(sql.sqlLinkName,k->new ArrayList<>()).add(sql);
        }
        for(SemanticEntry api:javaRows)if(Arrays.asList("API","ENTRY").contains(api.get("ROW_TYPE"))){Set<SemanticEntry> selected=new LinkedHashSet<>();for(String candidate:api.mapperCandidates){List<SemanticEntry> matches=index.get(candidate);if(matches==null)continue;matches=matches.stream().filter(row->matchesMapperScope(api,candidate,row)).collect(java.util.stream.Collectors.toList());if(matches.isEmpty())continue;if(matches.size()!=1){api.add("DIAGNOSTICS","복수 Mapper SQL 후보: "+candidate);continue;}SemanticEntry row=matches.get(0);if(row.sqlMethodKey.isEmpty()||api.methodCandidates.contains(row.sqlMethodKey))selected.add(row);}
            for(String method:api.methodCandidates)for(SemanticEntry row:methods.getOrDefault(method,Collections.emptyList())){if(row.sqlLinkName.isEmpty()||index.getOrDefault(row.sqlLinkName,Collections.emptyList()).stream().filter(candidate->matchesMapperScope(api,row.sqlLinkName,candidate)).count()==1)selected.add(row);else api.add("DIAGNOSTICS","복수 Mapper SQL 후보: "+row.sqlLinkName);}
            for(SemanticEntry sql:selected){String id=sql.get("ENTRY_ID");
                if(!executionReached(api,sql))continue;
                api.put("DB_USED","Y");
                api.relatedSql.put(id,sql);for(RuleSiteFact site:sql.ruleSites.values())if(!site.ruleId.equals(SqlRuleCoverage.INPUT)||sql.mapperInputTarget==null)api.ruleSites.merge(site.id,site,RuleSiteFact::merge);for(String key:Arrays.asList("DB_TABLES","DB_READ","DB_WRITE","SQL","DB_MAPPING"))for(String item:sql.items(key))api.add(key,"["+id+"] "+item);api.evidenceFiles.addAll(sql.evidenceFiles);api.add("EVIDENCE",sql.get("EVIDENCE"));api.add("DIAGNOSTICS","SQL 연결은 선언/타입·인자 수 후보이며 실제 실행·바인딩 미확인");if(!sql.get("ISSUES").isEmpty())SecurityRules.link(api,sql);sql.add("CALL_PATH","관련 진입점 후보: "+api.get("ENTRY_ID"));linkMapperInputs(api,sql);linkJdbcInputs(api,sql);evaluateMapperInput(api,sql);}
            if(objectAccess!=null&&api.domain==SemanticEntry.Domain.API){
                boolean complete=selected.stream().allMatch(sql->sql.sqlDeclarationComplete);
                for(MapperCallAssessment call:api.mapperCallSites.values()){
                    long matches=selected.stream().filter(sql->call.methodKey.equals(sql.sqlMethodKey)||call.matches(sql.sqlLinkName,sql)).count();
                    if(matches!=1)complete=false;
                }
                objectAccess.evaluate(api,complete,sqlScopeComplete);
            }
        }
        for(SemanticEntry sql:sqlRows)if(sql.mapperInputTarget!=null){RuleSiteFact site=mapperInputSite(sql,sql.mapperTextComplete&&!sql.mapperSubstitutionPresent);sql.ruleSites.putIfAbsent(site.id,site);}
    }
    private RuleSiteFact mapperInputSite(SemanticEntry sql,boolean known){return sql.mapperInputTarget.fact(SqlRuleCoverage.INPUT,!settings.enabled(SqlRuleCoverage.INPUT)?RuleSiteFact.State.DISABLED:known?RuleSiteFact.State.EVALUATED:RuleSiteFact.State.UNRESOLVED);}
    /** The SQL declaration is independently inventoried. Every selected static
     * call must have an actual visit with all supported substitution parameters;
     * absence of a recorded input never proves a constant. */
    private void evaluateMapperInput(SemanticEntry api,SemanticEntry sql){
        if(sql.mapperInputTarget==null)return;
        boolean known=sql.mapperTextComplete&&!sql.mapperSubstitutionPresent;
        if(sql.mapperTextComplete&&sql.mapperSubstitutionPresent&&!sql.mapperSubstitutionUnsupported&&!api.mapperTraceIncomplete&&!api.originPathsIncomplete){
            String namespace=sql.sqlLinkName;
            Set<String> params=new TreeSet<>();for(JavaSourceAnalyzer.SqlBinding binding:sql.sqlBindings)if(binding.role.equals(SqlTextSubstitution.ROLE))params.add(binding.parameter);
            List<MapperCallAssessment> calls=new ArrayList<>();for(MapperCallAssessment call:api.mapperCallSites.values())if(call.matches(namespace,sql))calls.add(call);
            known=!params.isEmpty()&&!calls.isEmpty()&&calls.stream().allMatch(call->call.covers(params));
        }
        RuleSiteFact site=mapperInputSite(sql,known);api.ruleSites.merge(site.id,site,RuleSiteFact::merge);sql.ruleSites.merge(site.id,site,RuleSiteFact::merge);
    }
    /** Java 메서드 자체의 식별자 및 선언 모듈을 모두 확인한다. XML은 동일 모듈만 자동 연결한다. */
    private static boolean matchesMapperScope(SemanticEntry api,String name,SemanticEntry sql){
        if(!sql.sqlMethodKey.isEmpty())return api.methodCandidates.contains(sql.sqlMethodKey);
        if(api.mapperCallSites.values().stream().anyMatch(call->call.namespace.equals(name))) {
            return api.mapperCallSites.values().stream().anyMatch(call->call.matches(name,sql));
        }
        if(api.sourceScope!=sql.sourceScope)return executionReached(api,sql);
        Set<String> scopes=api.mapperScopes.get(name);
        return scopes==null?api.sourceModule.equals(sql.sourceModule):scopes.size()==1&&scopes.contains(sql.sourceModule);
    }
    /** 실제 요청 원천→명시 @Param→SQL 바인딩의 세 근거가 모두 일치할 때만 컬럼 경로를 투영한다. */
    private void linkMapperInputs(SemanticEntry api,SemanticEntry sql){
        String namespace=sql.sqlLinkName;
        for(JavaSourceAnalyzer.MapperInput input:api.mapperInputs){
            if(!sql.sourceModule.equals(input.sourceModule)||sql.sourceScope!=input.sourceScope||(!namespace.isEmpty()&&!namespace.equals(input.namespace))
                    ||!sql.sqlMethodKey.isEmpty()&&!sql.sqlMethodKey.equals(input.methodKey))continue;
            for(SqlFact shape:sql.sqlFacts)for(SqlFact.ColumnUse use:shape.columns){
                if(use.sourceKind!=SqlFact.SourceKind.NAMED_BINDING||!use.source.equals(shape.language==SqlFact.Language.JPQL
                        ?":"+input.parameter:"#{"+input.parameter+"}"))continue;
                if(settings.enabled(ObjectAccessRuleCoverage.RULE))
                    ObjectAccessRuleCoverage.bindingFinding(api,sql,input.fieldId,use,"이름 바인딩 "+input.parameter,input.evidence);
            }
            for(JavaSourceAnalyzer.SqlBinding binding:sql.sqlBindings)if(binding.parameter.equals(input.parameter)){
                if(binding.role.equals(SqlTextSubstitution.ROLE)){linkSubstitution(api,sql,input,binding);continue;}
                String id=StableId.of("FLOW",api.get("ENTRY_ID"),sql.get("ENTRY_ID"),binding.column,binding.role,input.parameter,input.path,input.evidence,input.condition,binding.condition,input.protection);
                String condition=(input.condition.isEmpty()?"":" / Java 조건 "+input.condition)+(binding.condition.isEmpty()?"":" / SQL 조건 "+binding.condition);
                String path="["+id+"] 요청 "+input.path+" ("+input.type+") → "+input.namespace+" @Param("+input.parameter+") → "+binding.column+" / "+binding.role+" / "+input.protection+(input.classification.isEmpty()?"":" / 분류 "+input.classification)+" / SQL ID "+sql.get("ENTRY_ID")+" / 호출 "+input.evidence+" / SQL 근거 "+sql.get("EVIDENCE")+condition+" / 정적 경로 후보; 실제 DB 저장·조회 및 보호 미확인";
                if(!api.items("DB_MAPPING").contains(path)){api.add("DB_MAPPING",path);addSqlFlow(api,sql,input,binding,id,condition,path);}
                // 저장 컬럼과 조건 컬럼을 구분하여 조회 또는 삭제 조건을 저장이라고 표시하지 않는다.
                if(binding.role.equals("등록")||binding.role.equals("수정")){
                    if(!api.items("DB_WRITE").contains(path))api.add("DB_WRITE",path);
                    if(input.personalPlaintext){
                        api.put("DB_CLEAR","Y");
                        for(SqlFact fact:sql.sqlFacts)for(SqlFact.ColumnUse use:fact.columns)
                            if(use.role.writesValue&&use.column.equals(binding.column)&&use.source.equals("#{"+input.parameter+"}"))
                                storageFinding(api,sql,use,input.path,input.evidence);
                    }
                }
                else if(SqlFact.Role.fromLabel(binding.role).condition()){if(!api.items("DB_READ").contains(path))api.add("DB_READ",path);}
                // 본문/타입/실제 바인딩 미확인은 유지한다. 정적 선언 접근 경로가 확인된 것만 Y로 표시한다.
                api.put("DB_USED","Y");
            }
        }
    }
    /** SQL 원문 순번과 호출 인자 개수가 정확히 맞는 경우에만 실제 스칼라 원천을 연결한다. */
    private void linkJdbcInputs(SemanticEntry api,SemanticEntry sql){
        if(sql.sqlFacts.size()!=1)return;SqlFact shape=sql.sqlFacts.get(0);
        if(shape.positionalCount<1)return;
        Map<Integer,SqlFact.ColumnUse> positions=new TreeMap<>();
        Set<Integer> ambiguous=new HashSet<>();
        for(SqlFact.ColumnUse use:shape.columns){
            if(use.sourceKind==SqlFact.SourceKind.POSITIONAL_BINDING&&use.position>0&&positions.putIfAbsent(use.position,use)!=null)
                ambiguous.add(use.position);
        }
        ambiguous.forEach(positions::remove);
        for(JdbcArgumentFact input:api.jdbcArguments){
            if(!input.sqlId.equals(sql.get("ENTRY_ID")))continue;
            if(input.argumentCount!=shape.positionalCount){
                String diagnostic=(shape.language==SqlFact.Language.SQL?"JDBC":"JPQL")+" 위치 인자 개수 불일치 / SQL ID "+input.sqlId;
                if(!api.items("DIAGNOSTICS").contains(diagnostic))api.add("DIAGNOSTICS",diagnostic);
                continue;
            }
            SqlFact.ColumnUse use=positions.get(input.position);if(use==null)continue;
            String id=StableId.of("FLOW",api.get("ENTRY_ID"),input.sqlId,Integer.toString(input.position),use.column,use.role.name(),input.path,input.protection,input.condition);
            if(api.flowFacts.stream().anyMatch(f->f.id.equals(id)))continue;
            String destination=use.column+" / "+use.role.label+" / JDBC #"+input.position+" / SQL ID "+input.sqlId;
            String path="["+id+"] 요청 "+input.path+" ("+input.type+") → "+destination+" / "+input.protection+" / 호출 "+input.evidence+(input.condition.isEmpty()?"":" / Java 조건 "+input.condition)+" / 정적 위치 바인딩 후보; 실제 DB 실행 미확인";
            api.flowFacts.add(new JavaSourceAnalyzer.FlowFact(id,input.path,destination,input.type,input.protection,input.condition,input.evidence+" / "+sql.get("EVIDENCE"),input.depth));
            api.add("DB_MAPPING",path);api.add("DATA_FLOW",path);api.add(use.role.writesValue?"DB_WRITE":"DB_READ",path);api.put("DB_USED","Y");
            if(use.role.writesValue&&input.personalPlaintext){
                api.put("DB_CLEAR","Y");
                storageFinding(api,sql,use,input.path,input.evidence);
            }
            if(settings.enabled(ObjectAccessRuleCoverage.RULE))ObjectAccessRuleCoverage.bindingFinding(api,sql,input.fieldId,use,"위치 바인딩 #"+input.position,input.evidence);
        }
    }
    /** 저장의 실제 실행 여부와 분리해 평문 원천이 저장 인자에 도달한 근거를 연결한다. */
    private void storageFinding(SemanticEntry api,SemanticEntry sql,SqlFact.ColumnUse use,String source,String evidence){
        if(!settings.enabled(STORAGE_RULE))return;
        RuleSiteFact site=storageSite(sql,use,RuleSiteFact.State.EVALUATED);
        api.ruleSites.putIfAbsent(site.id,site);
        sql.ruleSites.putIfAbsent(site.id,site);
        SemanticEntry issue=SecurityRules.candidateEntry(STORAGE_RULE,evidence,site.id+":"+source,sql.sqlDeclaration);
        issue.add("REASONS",issue.get("ENTRY_ID")+": "+source+" / "+use.column+" / SQL ID "+sql.get("ENTRY_ID")+" / "+evidence);
        SecurityRules.link(api,issue);
    }
    private static RuleSiteFact storageSite(SemanticEntry sql,SqlFact.ColumnUse use,RuleSiteFact.State state){
        String ordinal=StableId.of("SQL_STORAGE_SLOT",use.column,use.role.name(),use.source,Integer.toString(use.position),use.condition);
        return new RuleSiteFact(STORAGE_RULE,sql.get("ENTRY_ID"),ordinal,sql.get("EVIDENCE"),state);
    }
    RuleScopeProof storageCoverage(List<SemanticEntry> sqlRows,boolean scopeComplete){
        Set<String> expected=new LinkedHashSet<>();
        for(SemanticEntry row:sqlRows)for(SqlFact fact:row.sqlFacts)for(SqlFact.ColumnUse use:fact.columns)if(use.role.writesValue){
            RuleSiteFact site=storageSite(row,use,settings.enabled(STORAGE_RULE)?RuleSiteFact.State.UNRESOLVED:RuleSiteFact.State.DISABLED);
            row.ruleSites.putIfAbsent(site.id,site);
            expected.add(site.id);
        }
        return new RuleScopeProof(STORAGE_RULE,"STRUCTURED_SQL_WRITE_SLOTS",expected,scopeComplete);
    }
    /** 문자열 치환은 컬럼 바인딩/DB 저장과 별개인 SQL 텍스트 목적지다. 실제 악용은 확정하지 않는다. */
    private void linkSubstitution(SemanticEntry api,SemanticEntry sql,JavaSourceAnalyzer.MapperInput input,JavaSourceAnalyzer.SqlBinding binding){
        String id=StableId.of("FLOW",api.get("ENTRY_ID"),sql.get("ENTRY_ID"),binding.role,input.parameter,input.path,input.evidence,input.condition,binding.condition,input.protection);
        String condition=(input.condition.isEmpty()?"":" / Java 조건 "+input.condition)+(binding.condition.isEmpty()?"":" / SQL 조건 "+binding.condition);
        String path="["+id+"] 요청 "+input.path+" ("+input.type+") → "+input.namespace+" @Param("+input.parameter+") → SQL 텍스트 / 문자열 치환 / "+input.protection+" / SQL ID "+sql.get("ENTRY_ID")+" / 호출 "+input.evidence+condition+" / 허용 목록·실제 치환 및 실행 미확인";
        addSqlFlow(api,sql,input,binding,id,condition,path);
        if(settings.enabled("SQL_INPUT")){
            SemanticEntry issue=SecurityRules.sqlCandidate("SQL_INPUT",sql.get("EVIDENCE"),id,sql.sqlDeclaration,sql.get("ENTRY_ID"));
            issue.add("REASONS",issue.get("ENTRY_ID")+": "+path);
            issue.put("SAFE_EXAMPLES",issue.get("ENTRY_ID")+": MyBatis 값은 #{id}로 바인딩; 정렬은 <choose>로 허용된 고정 컬럼명만 선택");
            SecurityRules.link(api,issue);
        }
    }
    /** SQL 목적지와 표시용 기여값을 동시에 기록하여 JSON/Excel이 동일한 원천을 사용한다. */
    private static void addSqlFlow(SemanticEntry api,SemanticEntry sql,JavaSourceAnalyzer.MapperInput input,JavaSourceAnalyzer.SqlBinding binding,String id,String condition,String path){
        if(api.flowFacts.stream().anyMatch(f->f.id.equals(id)))return;
        api.flowFacts.add(new JavaSourceAnalyzer.FlowFact(id,input.path,binding.column+" / "+binding.role+" / SQL ID "+sql.get("ENTRY_ID"),input.type,input.protection,condition,input.evidence+" / "+sql.get("EVIDENCE"),input.depth));
        api.add("DATA_FLOW",path);
    }
    /** Java SQL 선언은 원본 리터럴을 무조건 출력하지 않고 지원 문법 검증 후에만 출력한다. */
    static SemanticEntry statementEntry(Settings settings,String name,String methodKey,String semanticKey,String location,String origin,String text,boolean mapper,FindingScope declaration){return statementEntry(settings,name,methodKey,semanticKey,location,origin,text,mapper,declaration,SqlLexicalInput.BindStyle.MYBATIS_OR_JDBC);}
    static SemanticEntry statementEntry(Settings settings,String name,String methodKey,String semanticKey,String location,String origin,String text,boolean mapper,FindingScope declaration,SqlLexicalInput.BindStyle bindStyle){return statementEntry(settings,name,methodKey,semanticKey,location,origin,text,mapper,declaration,bindStyle,null);}
    static SemanticEntry statementEntry(Settings settings,String name,String methodKey,String semanticKey,String location,String origin,String text,boolean mapper,FindingScope declaration,SqlLexicalInput.BindStyle bindStyle,SqlRuleCoverage.Target target){
        return statementEntry(settings,name,methodKey,semanticKey,location,origin,text,mapper,declaration,bindStyle,target,"",null);
    }
    static SemanticEntry statementEntry(Settings settings,String name,String methodKey,String semanticKey,String location,String origin,String text,boolean mapper,FindingScope declaration,SqlLexicalInput.BindStyle bindStyle,SqlRuleCoverage.Target target,String module,DdlCatalog ddl){
        String id=StableId.of("SQL",semanticKey);SemanticEntry row=new SemanticEntry(id,"UNLINKED","DB·SQL");row.sqlMethodKey=methodKey;row.sqlDeclaration=declaration;row.sourceScope=SourceFile.Scope.forPath(declaration.file);if(mapper)row.sqlLinkName=name;row.put("SQL",name+" / "+origin);row.evidence(declaration.file,location+" / "+origin);row.confidence(Confidence.PARTIAL);row.put("DIAGNOSTICS","SQL 선언 후보; 실행·바인딩 미확인");
        row.sourceModule=module;
        String sql=text;
        SqlFact fact=parseForRow(row,sql,bindStyle,ddl);
        if(fact!=null){SqlFactProjection.apply(row,fact);if(settings.enabled("SQL_UNBOUNDED")&&unboundedChange(fact))SecurityRules.link(row,SecurityRules.candidateEntry("SQL_UNBOUNDED",location,id,declaration));}
        else row.add("DIAGNOSTICS","동적/복합 SQL 또는 지원 SQL 문법 불일치 — 테이블/컬럼 미확인; 원문 미출력");
        if(sql!=null&&mapper&&SqlTextSubstitution.hasToken(sql)){
            row.mapperSubstitutionPresent=true;
            if(sql.length()<=8192&&!sql.contains("<"))SqlTextSubstitution.collect(row,sql,"");else row.mapperSubstitutionUnsupported=true;
            if(settings.enabled("SQL_DYNAMIC"))SecurityRules.link(row,SecurityRules.candidateEntry("SQL_DYNAMIC",location,id,declaration));
        }
        // Annotation scripts can expand includes, bind and custom language drivers; raw text is not an exhaustive scan.
        boolean substitutionComplete=mapper&&SqlTextSubstitution.fullyScanned(sql)&&!sql.matches("(?is).*<\\s*(?:script|include|bind|if|choose|foreach|trim|where|set)\\b.*");
        if(target!=null)target.evaluate(row,settings,substitutionComplete,fact!=null);
        return row;
    }
    /** 외부 엔티티·DTD·스키마 접근 차단. 공식 MyBatis 외부 DTD 선언만 읽기 메모리에서 제거한다. */
    private void parse(SourceFile f,List<SemanticEntry> rows,MapperDataSources dataSources,DdlCatalog ddl)throws IOException,org.xml.sax.SAXException,ParserConfigurationException{
        ByteArrayOutputStream bytes=new ByteArrayOutputStream();try(InputStream in=f.open()){byte[] b=new byte[8192];int n;while((n=in.read(b))!=-1){if(bytes.size()+n>settings.maxFileBytes)throw new IOException("size");bytes.write(b,0,n);}}
        String text=settings.decode(bytes.toByteArray(),f.relativePath);if(text.startsWith("\uFEFF"))text=text.substring(1);
        text=MapperXmlProlog.strip(text);
        DocumentBuilderFactory fac=DocumentBuilderFactory.newInstance();fac.setNamespaceAware(true);fac.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING,true);fac.setFeature("http://apache.org/xml/features/disallow-doctype-decl",true);fac.setFeature("http://xml.org/sax/features/external-general-entities",false);fac.setFeature("http://xml.org/sax/features/external-parameter-entities",false);fac.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD,"");fac.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA,"");fac.setAttribute("http://www.oracle.com/xml/jaxp/properties/maxElementDepth","128");fac.setXIncludeAware(false);fac.setExpandEntityReferences(false);DocumentBuilder builder=fac.newDocumentBuilder();builder.setErrorHandler(new DefaultHandler());builder.setEntityResolver((p,s)->{throw new org.xml.sax.SAXException("blocked");});Document doc=builder.parse(new InputSource(new StringReader(text)));Element root=doc.getDocumentElement();
        if(plainElement(root)&&root.getTagName().equals("configuration")){
            dataSources.add(f,project.modulePath(f.relativePath),root);
            return;
        }
        if(!plainElement(root)||!root.getTagName().equals("mapper")){if("mapper".equals(root.getLocalName()))xmlRuleCoverage.incompleteAll();return;}
        String ns=root.getAttribute("namespace");boolean validNamespace=ns.matches(IDENT+"(?:\\."+IDENT+")*")&&safeIdentifier(ns);if(!validNamespace)ns="미확인";
        Map<String,Element> fragments=new HashMap<>(),resultMaps=new HashMap<>();Set<String> fragmentDuplicates=new HashSet<>(),resultDuplicates=new HashSet<>();
        // SQL fragment와 resultMap은 서로 독립된 이름 공간이다.
        Map<String,Integer> statementCounts=new HashMap<>();
        for(Node n=root.getFirstChild();n!=null;n=n.getNextSibling())if(n instanceof Element){
            Element e=(Element)n;if(!plainElement(e))continue;String id=e.getAttribute("id"),tag=e.getTagName();
            if(!id.matches(IDENT)||!safeIdentifier(id))continue;
            if(tag.equals("sql")){if(fragments.put(id,e)!=null)fragmentDuplicates.add(id);}
            else if(tag.equals("resultMap")){if(resultMaps.put(id,e)!=null)resultDuplicates.add(id);}
            else if(statementTag(tag))statementCounts.merge(id,1,Integer::sum);
        }
        fragmentDuplicates.forEach(fragments::remove);resultDuplicates.forEach(resultMaps::remove);
        int ordinal=0;
        for(Node n=root.getFirstChild();n!=null;n=n.getNextSibling())if(n instanceof Element){
            Element e=(Element)n;String tag=e.getTagName();if(!plainElement(e)){if(statementTag(e.getLocalName()))xmlRuleCoverage.incompleteAll();continue;}if(!statementTag(tag))continue;ordinal++;
            String id=e.getAttribute("id");boolean validId=id.matches(IDENT)&&safeIdentifier(id);if(!validId)id="미확인";
            boolean duplicate=validId&&statementCounts.getOrDefault(id,0)>1;
            // 정상 선언의 기존 ID는 유지한다. 충돌 선언은 개별 근거·위험을 잃지 않도록 별도 ID를 부여한다.
            String scope=duplicate||!validId||!validNamespace?StableId.of("SQL",f.relativePath,ns,id,tag,"declaration",Integer.toString(ordinal)):StableId.of("SQL",f.relativePath,ns,id,tag);
            SqlRuleCoverage.Target target=xmlRuleCoverage.declare(null,scope,f.relativePath+" / mapper "+ns+"."+id+" / declaration "+ordinal,true);
            SemanticEntry row=new SemanticEntry(scope,"UNLINKED","DB·SQL");row.sourceModule=project.modulePath(f.relativePath);row.sourceScope=f.scope;row.sqlDeclaration=FindingScope.file(f.relativePath);
            if(validNamespace&&validId)row.sqlLinkName=ns+"."+id;
            row.put("SQL",ns+"."+id+" / "+tag);row.evidence(f.relativePath,f.relativePath+" / mapper "+ns+"."+id+" (정확한 라인 미확인)");row.confidence(Confidence.PARTIAL);row.put("DIAGNOSTICS","관련 API 및 DB 런타임 미확인");
            if(duplicate)row.add("DIAGNOSTICS","동일 Mapper id 복수 선언 / databaseId·실제 선택 미확인");
            if(!validId||!validNamespace)row.add("DIAGNOSTICS","Mapper 식별자 형식 또는 보호값 검토 필요 / 원문 미출력");
            if(e.hasAttribute("databaseId"))row.add("DIAGNOSTICS","databaseId 조건 선언 / 실제 데이터소스 선택 미확인");
            String expanded=expand(e,fragments,ns,new HashSet<>(),0);String sql=expanded==null?e.getTextContent():expanded;
            boolean substitutionComplete=false,sqlComplete=false;
            if(expanded!=null){SqlFact fact=parseForRow(row,sql,SqlLexicalInput.BindStyle.MYBATIS_OR_JDBC,ddl);substitutionComplete=SqlTextSubstitution.fullyScanned(sql);sqlComplete=fact!=null;if(fact!=null){SqlFactProjection.apply(row,fact);if(settings.enabled("SQL_UNBOUNDED")&&unboundedChange(fact))SecurityRules.link(row,SecurityRules.candidateEntry("SQL_UNBOUNDED",f.relativePath+" / mapper "+ns+"."+id,scope,FindingScope.file(f.relativePath)));}else row.add("DIAGNOSTICS","동적/복합 SQL 또는 지원 SQL 문법 불일치 — 테이블/컬럼 미확인; 원문 미출력");}
            else {DynamicEvaluation coverage=dynamic(row,e,fragments,ns,f.relativePath+" / mapper "+ns+"."+id,scope,FindingScope.file(f.relativePath),ddl);substitutionComplete=coverage.substitution;sqlComplete=coverage.sql;}
            String mapping=e.getAttribute("resultMap");Element rm=resultMaps.get(mapping);if(!mapping.isEmpty()){if(rm==null)row.add("DIAGNOSTICS","resultMap 참조 미해결");else mapResults(row,rm);}

            if(expanded!=null&&sql.length()<=8192)SqlTextSubstitution.collect(row,sql,"");
            if(SqlTextSubstitution.hasToken(sql))row.mapperSubstitutionPresent=true;
            if(settings.enabled("SQL_DYNAMIC")&&(SqlTextSubstitution.hasToken(sql)||row.sqlBindings.stream().anyMatch(b->b.role.equals(SqlTextSubstitution.ROLE)))){SemanticEntry issue=SecurityRules.candidateEntry("SQL_DYNAMIC",f.relativePath+" / mapper "+ns+"."+id,scope,FindingScope.file(f.relativePath));SecurityRules.link(row,issue);}target.evaluate(row,settings,substitutionComplete&&!e.hasAttribute("lang"),sqlComplete&&!e.hasAttribute("lang"));rows.add(row);
        }
    }
    /** 외부 XML namespace의 동명 요소를 MyBatis 선언으로 해석하지 않는다. */
    private static boolean plainElement(Element element){return element.getNamespaceURI()==null||element.getNamespaceURI().isEmpty();}
    private static boolean statementTag(String name){return Arrays.asList("select","insert","update","delete").contains(name);}
    /** SQL 식별자도 API 이름과 같은 보호값 비출력 경계를 적용한다. */
    private static boolean safeIdentifier(String name){return name.length()<=512&&WireNamePolicy.safe(name);}
    /** 평가하지 않은 분기별 구조 후보만 기록한다. 실패한 구문과 원본 조건값은 출력하지 않는다. */
    private static final class DynamicEvaluation {final boolean substitution,sql;DynamicEvaluation(boolean substitution,boolean sql){this.substitution=substitution;this.sql=sql;}}
    private DynamicEvaluation dynamic(SemanticEntry row,Element statement,Map<String,Element> fragments,String ns,String location,String scope,FindingScope declaration,DdlCatalog ddl){
        boolean substitutionComplete=true,sqlComplete=true;
        DynamicSqlShape analyzer=new DynamicSqlShape(fragments,ns,settings.maxPathsPerEntry);try{List<DynamicSqlShape.Shape> candidates=analyzer.shapes(statement);int ordinal=0;if(candidates.isEmpty()){substitutionComplete=false;sqlComplete=false;}for(DynamicSqlShape.Shape shape:candidates){ordinal++;String sql=shape.sql;substitutionComplete&=SqlTextSubstitution.fullyScanned(sql);String label="[동적 형태 #"+ordinal+" / "+(shape.condition.isEmpty()?"정적 구조":shape.condition)+"] ";if(sql.length()<=8192)SqlTextSubstitution.collect(row,sql,label);if(SqlTextSubstitution.hasToken(sql)&&settings.enabled("SQL_DYNAMIC"))SecurityRules.link(row,SecurityRules.candidateEntry("SQL_DYNAMIC",location,scope,declaration));
            SqlFact fact=parseForRow(row,sql,SqlLexicalInput.BindStyle.MYBATIS_OR_JDBC,ddl);if(fact==null){sqlComplete=false;row.add("DIAGNOSTICS",label+"지원 SQL 문법 미해결; 원문 미출력");continue;}
            SqlFactProjection.apply(row,fact.withCondition(label));
            if(settings.enabled("SQL_UNBOUNDED")&&unboundedChange(fact))SecurityRules.link(row,SecurityRules.candidateEntry("SQL_UNBOUNDED",location,scope+":dynamic:"+ordinal,declaration));
        }row.add("DIAGNOSTICS","동적 SQL의 조건부 구조 후보 / OGNL·실제 분기 및 실행 SQL 미확인");}catch(SqlAnalysisLimit ex){substitutionComplete=false;sqlComplete=false;ex.record(row);}catch(IllegalArgumentException ex){substitutionComplete=false;sqlComplete=false;row.add("DIAGNOSTICS","동적/복합 SQL 또는 include 미해결; 원문 미출력");}finally{for(String note:analyzer.notes())row.add("DIAGNOSTICS",note);}return new DynamicEvaluation(substitutionComplete,sqlComplete);}
    /** 같은 Mapper의 정적 include만 확장한다. 순환, 속성 치환 및 외부 참조는 미해결로 남긴다. */
    private static String expand(Element e,Map<String,Element> fragments,String namespace,Set<String> active,int depth){if(depth>16)return null;StringBuilder out=new StringBuilder();for(Node n=e.getFirstChild();n!=null;n=n.getNextSibling()){if(n instanceof Text||n instanceof CDATASection)out.append(n.getNodeValue());else if(n instanceof Element){Element child=(Element)n;if(!plainElement(child)||!child.getTagName().equals("include")||child.getChildNodes().getLength()!=0)return null;String ref=child.getAttribute("refid");if(ref.startsWith(namespace+"."))ref=ref.substring(namespace.length()+1);if(!ref.matches(IDENT)||!active.add(ref)||!fragments.containsKey(ref))return null;String part=expand(fragments.get(ref),fragments,namespace,active,depth+1);active.remove(ref);if(part==null)return null;out.append(' ').append(part).append(' ');}if(out.length()>8192)return null;}return out.toString();}
    /** 명시적인 resultMap 직계 컬럼과 필드 매핑을 기록한다. 상속/복합 매핑은 별도 진단한다. */
    private static void mapResults(SemanticEntry row,Element e){if(e.hasAttribute("extends"))row.add("DIAGNOSTICS","resultMap 상속 미해결");for(Node n=e.getFirstChild();n!=null;n=n.getNextSibling())if(n instanceof Element){Element child=(Element)n;String col=child.getAttribute("column"),prop=child.getAttribute("property");if(Arrays.asList("id","result").contains(child.getTagName())&&plainElement(child)&&col.matches(IDENT)&&prop.matches(IDENT+"(?:\\."+IDENT+")*")&&safeIdentifier(col)&&safeIdentifier(prop))row.add("DB_MAPPING",col+" → "+prop+" / resultMap 선언; 실제 객체 매핑 미확인");else row.add("DIAGNOSTICS","resultMap 복합 매핑 미해결");}}
    /** MERGE는 별도 ON 조건을 가지므로 WHERE 없는 UPDATE/DELETE 규칙과 혼동하지 않는다. */
    private static boolean unboundedChange(SqlFact fact){return (fact.operation==SqlFact.Operation.UPDATE||fact.operation==SqlFact.Operation.DELETE)&&!fact.where;}
    /** 토큰화/민감값 제거 후에만 구문을 해석한다. 성공한 형태는 불변 모델로 반환한다. */
    static SqlFact parseStatement(String text){return parseStatement(text,SqlLexicalInput.BindStyle.MYBATIS_OR_JDBC);}
    static SqlFact parseStatement(String text,SqlLexicalInput.BindStyle bindStyle){
        try{return parseChecked(text,bindStyle,c->false);}catch(SqlAnalysisLimit ex){return null;}
    }
    private static SqlFact parseForRow(SemanticEntry row,String text,SqlLexicalInput.BindStyle style,DdlCatalog ddl){
        try{return parseChecked(text,style,c->ddl!=null&&ddl.declaresColumn(row.sourceModule,row.sourceScope,c));}
        catch(SqlAnalysisLimit ex){ex.record(row);return null;}
    }
    private static SqlFact parseChecked(String text,SqlLexicalInput.BindStyle bindStyle,java.util.function.Predicate<String> declaredColumn){
        SqlLexicalInput input=SqlLexicalInput.read(text,bindStyle);if(input==null)return null;
        // 기존 단순 SELECT/UPDATE 조건의 표시 역할만 유지한다. 의미 추출은 단일 구문 파서에서 수행한다.
        return SelectJoinParser.parse(input,SELECT.matcher(input.safeSql).matches()||simpleUpdate.matcher(input.safeSql).matches(),declaredColumn);
    }
    /** 명시 이름 및 제한 Bean 속성 경로만 구조화한다. JDBC 위치·OGNL·인덱스는 미해결이다. */
    static void binding(SemanticEntry row,String column,String value,String role,String condition){if(value.matches("#\\{[A-Za-z_][A-Za-z0-9_]*(?:\\.[A-Za-z_][A-Za-z0-9_]*){0,6}\\}"))row.sqlBindings.add(new JavaSourceAnalyzer.SqlBinding(column,value.substring(2,value.length()-1),role,condition));}

    public List<Row> analyze(Inventory inventory,List<Diagnostic> diagnostics){return new SemanticGraph(analyzeSemantic(inventory,diagnostics)).project();}

    public void link(List<Row> javaRows,List<Row> sqlRows){LegacyRowBridge bridge=new LegacyRowBridge();linkSemantic(bridge.importRows(javaRows),bridge.importRows(sqlRows));bridge.sync();}
    static Row javaStatement(Settings settings,String name,String methodKey,String semanticKey,String location,String origin,String text,boolean mapper,FindingScope declaration){return new LegacyRowBridge().exportRow(statementEntry(settings,name,methodKey,semanticKey,location,origin,text,mapper,declaration));}
    static Row javaStatement(Settings settings,String name,String methodKey,String semanticKey,String location,String origin,String text,boolean mapper,FindingScope declaration,SqlLexicalInput.BindStyle style){return new LegacyRowBridge().exportRow(statementEntry(settings,name,methodKey,semanticKey,location,origin,text,mapper,declaration,style));}
}
