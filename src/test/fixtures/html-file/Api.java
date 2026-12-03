package fixture;

import org.springframework.web.bind.annotation.*;
import org.springframework.stereotype.Controller;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Base64;

/** 합성 소스: 분석만 수행하며 대상 메서드는 실행하지 않는다. */
@RestController
@RequestMapping(produces="text/html")
class HtmlApi {
    private RenderService service;
    @GetMapping("/html") String html(@RequestParam String message) { return "<p>" + service.echo(message) + "</p>"; }
    @GetMapping(value="/json", produces="application/json") String json(@RequestParam String message) { return message; }
    @GetMapping(value="/multi", produces={"text/html","application/json"}) String multi(@RequestParam String message) { return message; }
    @GetMapping("/constant") String constant(@RequestParam String message) { return "fixed"; }
    @GetMapping("/encoded") String encoded(@RequestParam String message) { return Base64.getEncoder().encodeToString(message.getBytes()); }
    @GetMapping("/branch") String branch(@RequestParam String message, @RequestParam boolean flag) { if(flag) return message; return "fixed"; }
    @GetMapping("/overwrite") String overwrite(@RequestParam String message) { message="fixed"; return message; }
}
class RenderService { String echo(String input) { return input; } }
@Controller
class ViewApi {
    @GetMapping(value="/view",produces="text/html") String view(@RequestParam String view) { return view; }
    @ResponseBody @GetMapping(value="/body",produces="text/html") String body(@RequestParam String message) { return message; }
}
@RestController
class FileApi {
    @PostMapping("/write") void write(@RequestParam String phoneNo) throws Exception { Files.write(Paths.get("fixture.txt"),phoneNo.getBytes()); }
    @PostMapping("/writeString") void writeString(@RequestParam String phoneNo) throws Exception { Files.writeString(Paths.get("fixture.txt"),phoneNo); }
    @PostMapping("/writeEncoded") void writeEncoded(@RequestParam String phoneNo) throws Exception { Files.write(Paths.get("fixture.txt"),Base64.getEncoder().encodeToString(phoneNo.getBytes()).getBytes()); }
    @PostMapping("/copy") void copy(@RequestParam String target) throws Exception { Files.copy(Paths.get("fixture.txt"),Paths.get(target)); }
    @PostMapping("/move") void move(@RequestParam String source,@RequestParam String target) throws Exception { Files.move(Paths.get(source),Paths.get(target)); }
    @PostMapping("/safe") void safe(@RequestParam String phoneNo) throws Exception { Files.write(Paths.get("fixture.txt"),new byte[0]); }
    @PostMapping("/pathOnly") void pathOnly(@RequestParam String phoneNo) throws Exception { Files.write(Paths.get(phoneNo),new byte[0]); }
    @PostMapping("/shadow") void shadow(@RequestParam String phoneNo, Fake Files) { Files.writeString("fixture.txt",phoneNo); }
}
class Fake { void writeString(String target,String value) {} }
