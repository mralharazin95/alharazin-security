package demo;

@RestController
@RequestMapping(value = "/api/reports")
public class ReportController {
    @GetMapping
    public List<Report> all() { return reports; }

    @RequestMapping(value = "/{id}", method = RequestMethod.DELETE)
    public void drop(@PathVariable Long id) { }
}
