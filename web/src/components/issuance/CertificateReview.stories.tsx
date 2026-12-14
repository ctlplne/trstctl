import type { Meta, StoryObj } from "@storybook/react-vite";
import { CertificateReview } from "./CertificateReview";

const meta = { title: "Issuance/Certificate review", component: CertificateReview } satisfies Meta<typeof CertificateReview>;
export default meta;
type Story = StoryObj<typeof meta>;

export const LimitedLifetime: Story = {
  args: {
    review: {
      requested_ttl_seconds: 2592000,
      effective_ttl_seconds: 21600,
      profile: "payments",
      profile_version: 7,
      issuer_source: "platform",
      issuer_id: "trstctl-issuing-ca",
      csr_supplied: true,
      csr_identifiers: {
        common_name: "payments.example.test",
        dns_names: ["payments.example.test", "api.example.test"],
        ip_addresses: ["192.0.2.1"],
        uris: [],
        email_addresses: [],
        requested_ekus: ["serverAuth"],
        key_algorithm: "ECDSA",
        key_bits: 256,
        spki_sha256: "da".repeat(32),
        csr_sha256: "5e".repeat(32),
      },
    },
  },
};
export const Unavailable: Story = { args: { review: { requested_ttl_seconds: 2592000, effective_ttl_seconds: 21600, csr_supplied: true } } };
