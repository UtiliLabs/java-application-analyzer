package example;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/members")
class MemberController {
    /** 회원 상세 조회 */
    @GetMapping("/{id}")
    MemberResponse detail(@PathVariable long id) { return service.find(id); }
    /** 회원 등록 */
    @PostMapping
    MemberResponse create(@RequestBody MemberRequest request) { return service.create(request); }
    MemberService service;
}
