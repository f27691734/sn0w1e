final class DemoService {
    Process printLabel(String label) throws java.io.IOException {
        if (!java.util.Set.of("blue", "green").contains(label)) {
            throw new IllegalArgumentException("unsupported label");
        }
        return new ProcessBuilder("demo-printer", label).start();
    }
}
