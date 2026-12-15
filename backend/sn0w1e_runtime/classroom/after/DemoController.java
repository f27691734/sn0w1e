interface DemoMapper {
    String byName(java.util.Map<String, String> params);
}

final class DemoController {
    String lookup(DemoMapper mapper, String name) {
        return mapper.byName(java.util.Map.of("name", name));
    }

    Process submit(DemoService service, String label) throws java.io.IOException {
        return service.printLabel(label);
    }
}
