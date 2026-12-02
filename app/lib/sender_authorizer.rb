# frozen_string_literal: true

# Picks the domain an outgoing message is sent from, using its From header or,
# if the server allows it, its Sender header.
class SenderAuthorizer

  def initialize(server:, credential: nil)
    @server = server
    @credential = credential
  end

  # Every address in From, or else in Sender, must be on an authenticated domain
  # and allowed by the credential.
  #
  # @return [Array(Domain, nil), Array(nil, Symbol)] the domain, or nil and
  #   :unauthenticated_domain or :sender_not_permitted
  def authorize(from:, sender:)
    headers = [from]
    headers << sender if @server.allow_sender?

    sender_not_permitted = false
    headers.each do |header|
      # Restricted credentials reject entries without a domain, so nothing
      # unchecked can be shown next to an allowed address.
      addresses = self.class.addresses_in(header, ignore_entries_without_domain: !restricted?)
      next if addresses.empty?

      domains = addresses.map { |address| @server.authenticated_domain_for_address(address) }
      next if domains.include?(nil)

      if @credential && !addresses.all? { |address| @credential.sender_allowed?(address) }
        sender_not_permitted = true
        next
      end

      return [domains.first, nil]
    end

    [nil, sender_not_permitted ? :sender_not_permitted : :unauthenticated_domain]
  end

  # Every address in a header. Entries without a domain, such as "Smith" in
  # "Smith, John <j@x.com>", are skipped, or reject the whole header if
  # ignore_entries_without_domain is false. A value that isn't valid RFC 5322
  # is read leniently if it has one "@", and rejected otherwise as it may hide
  # a second address.
  def self.addresses_in(header, ignore_entries_without_domain: true)
    Array(header).flat_map do |value|
      value = value.to_s.dup.force_encoding(Encoding::UTF_8).scrub
      begin
        addresses = Mail::AddressList.new(value).addresses
        return [] if !ignore_entries_without_domain && addresses.any? { |address| address.domain.blank? }

        addresses.select { |address| address.domain.present? }.map(&:address)
      rescue Mail::Field::ParseError
        return [] unless value.count("@") == 1

        [Postal::Helpers.strip_name_from_address(value)]
      end
    end
  end

  # Restricted credentials may only send messages with one From and one Sender
  # header, so the one checked is the one shown.
  def multiple_sender_headers?(raw_message)
    return false unless restricted?

    header = raw_message.to_s.lstrip.split(Mail::Message::HEADER_SEPARATOR, 2).first.to_s
    fields = header.split(Mail::Constants::HEADER_SPLIT).filter_map { |line| Mail::Field.parse(line) }
    %w[From Sender].any? { |name| fields.count { |field| field.responsible_for?(name) } > 1 }
  end

  private

  def restricted?
    @credential&.restricted_senders? || false
  end

end
