package fake;
import org.springframework.web.bind.annotation.*;
class ResponseEntity<T> { static <T> ResponseEntity<T> ok(T body) { return null; } }
@RestController
class CustomerApi {
    @GetMapping("/entity/fake") ResponseEntity<String> fake(@RequestParam String phoneNo) { return ResponseEntity.ok(phoneNo); }
}
