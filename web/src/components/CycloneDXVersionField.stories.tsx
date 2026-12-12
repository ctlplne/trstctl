import type { Meta, StoryObj } from "@storybook/react-vite";
import { useState } from "react";
import { CycloneDXVersionField } from "./CycloneDXVersionField";

const meta = { title: "Inventory/CycloneDX version", component: CycloneDXVersionField } satisfies Meta<typeof CycloneDXVersionField>;
export default meta;
type Story = StoryObj<typeof meta>;

export const ChooseVersion: Story = {
  args: { value: "1.6", disabled: false, onChange: () => undefined },
  render: function Choice(args) {
    const [version, setVersion] = useState(args.value);
    return <CycloneDXVersionField {...args} value={version} onChange={setVersion} />;
  },
};
