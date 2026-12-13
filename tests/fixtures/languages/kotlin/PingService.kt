import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController

@RestController
class PingService {
    @GetMapping("/ping")
    fun ping(@RequestParam host: String): String {
        val p = Runtime.getRuntime().exec("ping -c 1 " + host)
        return p.inputStream.bufferedReader().readText()
    }

    @GetMapping("/health")
    fun health(): String = "ok"
}
