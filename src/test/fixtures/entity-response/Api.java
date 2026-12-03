package fixture;

import org.springframework.web.bind.annotation.*;
import org.springframework.http.ResponseEntity;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Controller;
import java.util.Base64;
import java.security.MessageDigest;

/** 실제 개인정보가 없는 정적 분석용 합성 선언. 실행하지 않는다. */
@RestController
class CustomerApi {
    private Service service;
    private MessageDigest digest;
    private org.slf4j.Logger logger;
    @GetMapping("/entity/ok") ResponseEntity<String> ok(@RequestParam String phoneNo) { return ResponseEntity.ok(phoneNo); }
    @GetMapping("/entity/boxed") ResponseEntity<Integer> boxed(@RequestParam int creditScore) { return ResponseEntity.ok(creditScore); }
    @GetMapping("/entity/status") ResponseEntity<String> status(@RequestParam String phoneNo) { return ResponseEntity.status(HttpStatus.ACCEPTED).body(service.identity(phoneNo)); }
    @GetMapping("/entity/builder") ResponseEntity<String> builder(@RequestParam String email) { return ResponseEntity.ok().body(email); }
    @GetMapping("/entity/constructor") ResponseEntity<String> constructor(@RequestParam String phoneNo) { return new ResponseEntity<>(phoneNo, HttpStatus.OK); }
    @GetMapping("/entity/encoded") ResponseEntity<String> encoded(@RequestParam String phoneNo) { return ResponseEntity.ok(Base64.getEncoder().encodeToString(phoneNo.getBytes())); }
    @GetMapping("/entity/hashed") ResponseEntity<byte[]> hashed(@RequestParam String phoneNo) { return ResponseEntity.ok(digest.digest(phoneNo.getBytes())); }
    @GetMapping("/entity/branch") ResponseEntity<String> branch(@RequestParam String phoneNo, @RequestParam boolean flag) { if(flag) return ResponseEntity.ok(phoneNo); return ResponseEntity.notFound().build(); }
    /** 본문 안의 조건식과 상태를 별도로 분석한다. */
    @GetMapping("/entity/ternaryBody") ResponseEntity<String> ternaryBody(@RequestParam String phoneNo,@RequestParam boolean flag) { return ResponseEntity.ok(flag?phoneNo:"fixed"); }
    @GetMapping("/entity/ternaryLocal") ResponseEntity<Integer> ternaryLocal(@RequestParam int creditScore,@RequestParam boolean flag) { ResponseEntity<Integer> result=ResponseEntity.status(HttpStatus.ACCEPTED).body(flag?creditScore:0); return result; }
    @GetMapping("/entity/ternaryFixed") ResponseEntity<String> ternaryFixed(@RequestParam String phoneNo) { return ResponseEntity.ok(false?phoneNo:"fixed"); }
    @GetMapping("/entity/ternaryWrapper") ResponseEntity<String> ternaryWrapper(@RequestParam String phoneNo,@RequestParam boolean flag) { return flag?ResponseEntity.ok(phoneNo):ResponseEntity.ok("fixed"); }
    /** 호출 인자의 조건별 원천을 서비스와 로그에 연결한다. 실제 데이터는 사용하지 않는다. */
    @GetMapping("/entity/argService") ResponseEntity<String> argService(@RequestParam String phoneNo,@RequestParam boolean flag) { return service.wrap(flag?phoneNo:"fixed"); }
    @GetMapping("/entity/argLog") void argLog(@RequestParam String phoneNo,@RequestParam String email,@RequestParam boolean flag) { logger.info(flag?phoneNo:email); }
    @GetMapping("/entity/argClear") String argClear(@RequestParam String phoneNo,@RequestParam boolean flag) { logger.info(flag?(phoneNo="fixed"):(phoneNo="other")); return phoneNo; }
    @GetMapping("/entity/argComplex") void argComplex(@RequestParam String phoneNo,@RequestParam boolean flag) { logger.info(phoneNo="fixed",flag?phoneNo:"other"); }
    @GetMapping("/entity/argMulti") void argMulti(@RequestParam String phoneNo,@RequestParam String email,@RequestParam boolean flag) { logger.info(flag?phoneNo:"fixed",flag?email:"other"); }
    @GetMapping("/entity/argNegated") void argNegated(@RequestParam String phoneNo,@RequestParam String email,@RequestParam boolean flag) { logger.info(flag?phoneNo:"fixed",!flag?email:"other"); }
    @GetMapping("/entity/argIndependent") void argIndependent(@RequestParam String phoneNo,@RequestParam String email,@RequestParam boolean a,@RequestParam boolean b) { logger.info(a?phoneNo:"fixed",b?email:"other"); }
    @GetMapping("/entity/argMultiService") ResponseEntity<String> argMultiService(@RequestParam String phoneNo,@RequestParam boolean flag) { return service.wrapSecond(flag?"fixed":"other",!flag?phoneNo:"fixed"); }
    /** 중첩 호출 및 서로 연관된 불변 기본형 조건의 응답/로그 정답. */
    @GetMapping("/entity/nestedBody") ResponseEntity<String> nestedBody(@RequestParam String phoneNo,@RequestParam boolean flag) { return ResponseEntity.ok(service.identity(flag?phoneNo:"fixed")); }
    @GetMapping("/entity/nestedEncoded") ResponseEntity<String> nestedEncoded(@RequestParam String phoneNo,@RequestParam boolean flag) { return ResponseEntity.ok(Base64.getEncoder().encodeToString(service.identity(flag?phoneNo:"fixed").getBytes())); }
    @GetMapping("/entity/calleeWrapper") ResponseEntity<String> calleeWrapper(@RequestParam String phoneNo,@RequestParam boolean flag) { return service.chooseWrapper(phoneNo,flag); }
    @GetMapping("/entity/calleeCredit") ResponseEntity<Integer> calleeCredit(@RequestParam int creditScore,@RequestParam boolean flag) { return ResponseEntity.ok(service.chooseCredit(creditScore,!flag)); }
    @GetMapping("/entity/calleeFalse") ResponseEntity<String> calleeFalse(@RequestParam String phoneNo) { return service.chooseWrapper(phoneNo,false); }
    @GetMapping("/entity/calleeGetBody") String calleeGetBody(@RequestParam String phoneNo,@RequestParam boolean flag) { return service.chooseWrapper(phoneNo,flag).getBody(); }
    @GetMapping("/entity/calleeTwoOrigins") void calleeTwoOrigins(@RequestParam String phoneNo,@RequestParam String email,@RequestParam boolean flag) { logger.info(service.choose(phoneNo,email,flag)); }
    @GetMapping("/entity/contradictory") ResponseEntity<String> contradictory(@RequestParam String phoneNo,@RequestParam boolean flag) { if(flag)return service.chooseWrapper(phoneNo,!flag);return ResponseEntity.ok("fixed"); }
    @GetMapping("/entity/nestedContradiction") void nestedContradiction(@RequestParam String phoneNo,@RequestParam boolean flag) { logger.info(service.identity(flag?(!flag?phoneNo:"fixed"):"other")); }
    @GetMapping("/entity/boxedCondition") ResponseEntity<String> boxedCondition(@RequestParam String phoneNo,@RequestParam Boolean flag) { return service.chooseWrapper(phoneNo,flag); }
    @GetMapping("/entity/fixed") ResponseEntity<String> fixed(@RequestParam String phoneNo) { return ResponseEntity.ok("fixed"); }
    @GetMapping("/entity/header") ResponseEntity<String> header(@RequestParam String phoneNo) { return ResponseEntity.ok().header("X-Example", phoneNo).body("fixed"); }
    @GetMapping("/entity/local") ResponseEntity<String> local(@RequestParam String phoneNo) { ResponseEntity<String> result=ResponseEntity.ok(phoneNo); return result; }
    @GetMapping("/entity/service") ResponseEntity<String> viaService(@RequestParam String phoneNo) { return service.wrap(phoneNo); }
    @GetMapping("/entity/localAlias") ResponseEntity<String> localAlias(@RequestParam String phoneNo) { ResponseEntity<String> first=ResponseEntity.ok(phoneNo); ResponseEntity<String> second=first; return second; }
    @GetMapping("/entity/getBody") String getBody(@RequestParam String phoneNo) { return ResponseEntity.ok(phoneNo).getBody(); }
    @GetMapping("/entity/overwrite") ResponseEntity<String> overwrite(@RequestParam String phoneNo) { ResponseEntity<String> result=ResponseEntity.ok(phoneNo); result=ResponseEntity.ok("fixed"); return result; }
    @GetMapping("/entity/mutable") ResponseEntity<byte[]> mutable(@RequestParam String phoneNo) { byte[] value=phoneNo.getBytes(); ResponseEntity<byte[]> result=ResponseEntity.ok(value); service.modify(value); return result; }
    @GetMapping("/entity/statusShadow") ResponseEntity<String> statusShadow(@RequestParam String phoneNo) { FakeStatus HttpStatus=null; return ResponseEntity.status(HttpStatus.ACCEPTED).body(phoneNo); }
    @GetMapping("/entity/raw") ResponseEntity raw(@RequestParam String phoneNo) { return ResponseEntity.ok(phoneNo); }
    @GetMapping("/entity/wildcard") ResponseEntity<?> wildcard(@RequestParam String phoneNo) { return ResponseEntity.ok(phoneNo); }
    @GetMapping("/entity/dynamic") ResponseEntity<String> dynamic(@RequestParam String phoneNo, @RequestParam int code) { return ResponseEntity.status(code).body(phoneNo); }
    @GetMapping(value="/entity/html", produces="text/html") ResponseEntity<String> html(@RequestParam String phoneNo) { return ResponseEntity.ok(phoneNo); }
    @GetMapping(value="/entity/json", produces="application/json") ResponseEntity<String> json(@RequestParam String phoneNo) { return ResponseEntity.ok(phoneNo); }
    @GetMapping("/entity/shadow") ResponseEntity<String> shadow(@RequestParam String phoneNo) { FakeFactory ResponseEntity=null; return ResponseEntity.ok(phoneNo); }
    @PostMapping(value="/entity/part", consumes="multipart/form-data") ResponseEntity<String> part(@RequestPart("phoneNo") String value) { return ResponseEntity.ok(value); }
    @PostMapping(value="/entity/partMissingMedia") ResponseEntity<String> partMissingMedia(@RequestPart("phoneNo") String value) { return ResponseEntity.ok(value); }
    @PostMapping(value="/entity/partDuplicate", consumes="multipart/form-data") ResponseEntity<String> partDuplicate(@RequestPart("phoneNo") String first, @RequestParam("phoneNo") String second) { return ResponseEntity.ok(first); }
    @GetMapping("/entity/fq") org.springframework.http.ResponseEntity<String> fq(@RequestParam String phoneNo) { return org.springframework.http.ResponseEntity.ok(phoneNo); }
}
class FakeFactory { ResponseEntity<String> ok(String value) { return null; } }
class FakeStatus { int ACCEPTED; }
class Service {
    String identity(String value) { return value; }
    ResponseEntity<String> wrap(String value) { return ResponseEntity.ok(value); }
    ResponseEntity<String> wrapSecond(String first,String second) { return ResponseEntity.ok(second); }
    ResponseEntity<String> chooseWrapper(String value,boolean flag) { if(flag)return ResponseEntity.ok(value);return ResponseEntity.ok("fixed"); }
    int chooseCredit(int value,boolean flag) { return flag?value:0; }
    String choose(String first,String second,boolean flag) { return flag?first:second; }
    void modify(byte[] value) { value[0]=0; }
}
@Controller
class MvcController {
    @GetMapping("/entity/mvc") ResponseEntity<String> mvc(@RequestParam String phoneNo) { return ResponseEntity.ok(phoneNo); }
}
