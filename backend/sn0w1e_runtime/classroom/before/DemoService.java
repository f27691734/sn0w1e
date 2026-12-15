final class DemoService {
    Process printLabel(String label) throws java.io.IOException {
        return Runtime.getRuntime().exec("demo-printer " + label);
    }
}
