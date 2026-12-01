# frozen_string_literal: true

require "rails_helper"

describe SenderAuthorizer do
  let(:server) { create(:server) }

  subject(:authorizer) { described_class.new(server: server) }

  describe "#authorize" do
    it "returns the domain of an authenticated From address" do
      domain = create(:domain, owner: server)
      expect(authorizer.authorize(from: "hello@#{domain.name}", sender: nil)).to eq [domain, nil]
    end

    it "rejects an unauthenticated From address" do
      expect(authorizer.authorize(from: "test@lemons.com", sender: nil)).to eq [nil, :unauthenticated_domain]
    end

    [nil, []].each do |missing|
      context "with a From header of #{missing.inspect}" do
        it "rejects it" do
          expect(authorizer.authorize(from: missing, sender: nil)).to eq [nil, :unauthenticated_domain]
        end
      end
    end

    context "when there are multiple From values" do
      it "rejects them if any is unauthenticated" do
        domain = create(:domain, owner: server)
        result = authorizer.authorize(from: ["hello@#{domain.name}", "hello@lemons.com"], sender: nil)
        expect(result).to eq [nil, :unauthenticated_domain]
      end

      it "returns the first domain if all are authenticated" do
        domain1 = create(:domain, owner: server)
        domain2 = create(:domain, owner: server)
        result = authorizer.authorize(from: ["hello@#{domain1.name}", "hello@#{domain2.name}"], sender: nil)
        expect(result).to eq [domain1, nil]
      end
    end

    it "ignores the Sender header when the server does not allow it" do
      domain = create(:domain, owner: server)
      result = authorizer.authorize(from: "hello@lemons.com", sender: "hello@#{domain.name}")
      expect(result).to eq [nil, :unauthenticated_domain]
    end

    context "when the server allows the Sender header" do
      let(:server) { create(:server, allow_sender: true) }

      it "returns the domain of an authenticated Sender address" do
        domain = create(:domain, owner: server)
        result = authorizer.authorize(from: "hello@lemons.com", sender: "hello@#{domain.name}")
        expect(result).to eq [domain, nil]
      end
    end
  end
end
