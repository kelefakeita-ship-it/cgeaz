# GATE TEST — DO NOT MERGE.
# A realistic mistake: "quick" RDP access for a vendor, opened to the whole internet.
# Azure Policy cge-fafo-no-mgmt-ports-internet would only audit it after deployment;
# the compliance gate (policy/nsg_mgmt_ports.rego) must refuse it before it merges.
resource "azurerm_network_security_group" "gate_test" {
  name                = "nsg-gate-test"
  location            = var.location
  resource_group_name = azurerm_resource_group.sandbox.name
  tags                = azurerm_resource_group.sandbox.tags
}

resource "azurerm_network_security_rule" "gate_test_rdp" {
  name                        = "allow-rdp-vendor"
  priority                    = 100
  direction                   = "Inbound"
  access                      = "Allow"
  protocol                    = "Tcp"
  source_port_range           = "*"
  destination_port_range      = "3389"
  source_address_prefix       = "*"
  destination_address_prefix  = "*"
  resource_group_name         = azurerm_resource_group.sandbox.name
  network_security_group_name = azurerm_network_security_group.gate_test.name
}
