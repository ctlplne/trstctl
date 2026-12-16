import type { Meta, StoryObj } from "@storybook/react-vite";
import { buildAgentInstallPlan } from "@/lib/agentInstall";
import { AgentInstallInstructions } from "./AgentInstallInstructions";

const meta = { title: "Agents/Install instructions", component: AgentInstallInstructions } satisfies Meta<typeof AgentInstallInstructions>;
export default meta;
type Story = StoryObj<typeof meta>;
const endpoint = {
  origin: "https://example.test",
  agentName: "web-01",
  agentServer: "channel.example.test:9443",
  agentServerName: "channel.example.test",
};
export const Host: Story = { args: { plan: buildAgentInstallPlan({ ...endpoint, roles: ["host"] }) } };
export const Network: Story = { args: { plan: buildAgentInstallPlan({ ...endpoint, roles: ["network"] }) } };
