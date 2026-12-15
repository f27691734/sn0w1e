import java.util.logging.Logger;

public final class ContactController {
    private static final Logger LOG = Logger.getLogger("demo");

    public String submit(String contact) {
        LOG.info("Submitted contact: " + contact);
        return new ContactService().receipt(contact);
    }

    public static void main(String[] args) {
        new ContactController().submit("demo@example.invalid");
    }
}
