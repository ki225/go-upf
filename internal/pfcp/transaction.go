package pfcp

import (
	"fmt"
	"net"
	"time"

	"github.com/pkg/errors"
	"github.com/sirupsen/logrus"
	"github.com/wmnsk/go-pfcp/message"

	logger_util "github.com/free5gc/util/logger"
)

type TxTransaction struct {
	server         *PfcpServer
	raddr          net.Addr
	seq            uint32
	id             string
	retransTimeout time.Duration
	maxRetrans     uint8
	req            message.Message
	msgBuf         []byte
	timer          *time.Timer
	retransCount   uint8
	log            *logrus.Entry
}

type RxTransaction struct {
	server  *PfcpServer
	raddr   net.Addr
	source  replySource
	seq     uint32
	id      string
	timeout time.Duration
	msgBuf  []byte
	timer   *time.Timer
	log     *logrus.Entry
}

func NewTxTransaction(
	server *PfcpServer,
	raddr net.Addr,
	seq uint32,
) *TxTransaction {
	tx := &TxTransaction{
		server:         server,
		raddr:          raddr,
		seq:            seq,
		id:             fmt.Sprintf("%s-%d", raddr, seq),
		retransTimeout: server.cfg.Pfcp.RetransTimeout,
		maxRetrans:     server.cfg.Pfcp.MaxRetrans,
	}
	tx.log = server.log.WithField(logger_util.FieldPFCPTxTransaction, tx.id)
	return tx
}

func (tx *TxTransaction) send(req message.Message) error {
	tx.log.Debugf("send req")

	setReqSeq(req, tx.seq)
	b := make([]byte, req.MarshalLen())
	err := req.MarshalTo(b)
	if err != nil {
		return err
	}

	// Start tx retransmission timer
	tx.req = req
	tx.msgBuf = b
	tx.timer = tx.startTimer()

	_, err = tx.server.conn.WriteTo(b, tx.raddr)
	if err != nil {
		return err
	}

	return nil
}

func (tx *TxTransaction) recv(rsp message.Message) message.Message {
	tx.log.Debugf("recv rsp, delete txtr")

	// Stop tx retransmission timer
	tx.timer.Stop()
	tx.timer = nil

	delete(tx.server.txTrans, tx.id)
	return tx.req
}

func (tx *TxTransaction) handleTimeout() {
	if tx.retransCount < tx.maxRetrans {
		if req, ok := tx.req.(*sessionReportRequest); ok && tx.server.dispatcher.retryUsageReportAtCurrentController(req) {
			delete(tx.server.txTrans, tx.id)
			return
		}
		//<TS 29.244 R17 §6.4>: An in-transaction retransmission keeps the original bytes and destination.
		// Start tx retransmission timer
		tx.retransCount++
		tx.log.Debugf("timeout, retransCount(%d)", tx.retransCount)
		_, err := tx.server.conn.WriteTo(tx.msgBuf, tx.raddr)
		if err != nil {
			tx.log.Errorf("retransmit[%d] error: %v", tx.retransCount, err)
		}
		tx.timer = tx.startTimer()
	} else {
		tx.log.Debugf("max retransmission reached - delete txtr")
		delete(tx.server.txTrans, tx.id)
		err := tx.server.dispatcher.HandleRequestTimeout(tx.req, tx.raddr)
		if err != nil {
			tx.log.Errorf("HandleRequestTimeout: %v", err)
		}
	}
}

func (tx *TxTransaction) startTimer() *time.Timer {
	tx.log.Debugf("start timer(%s)", tx.retransTimeout)
	t := time.AfterFunc(
		tx.retransTimeout,
		func() {
			tx.server.NotifyTransTimeout(TX, tx.id)
		},
	)
	return t
}

func newRxTransaction(
	server *PfcpServer,
	id string,
	raddr net.Addr,
	seq uint32,
	source replySource,
) *RxTransaction {
	rx := &RxTransaction{
		server:  server,
		raddr:   raddr,
		source:  source,
		seq:     seq,
		id:      id,
		timeout: server.cfg.Pfcp.RetransTimeout * time.Duration(server.cfg.Pfcp.MaxRetrans+1),
	}
	rx.log = server.log.WithField(logger_util.FieldPFCPRxTransaction, rx.id)
	// Start rx timer to delete rx
	rx.timer = rx.startTimer()
	return rx
}

func (rx *RxTransaction) send(rsp message.Message) error {
	rx.log.Debugf("send rsp")

	b := make([]byte, rsp.MarshalLen())
	err := rsp.MarshalTo(b)
	if err != nil {
		return err
	}

	rx.msgBuf = b
	return rx.source.writeResponse(rx.server.conn, b, rx.raddr)
}

func (rx *RxTransaction) retransmit() error {
	if len(rx.msgBuf) == 0 {
		rx.log.Warnf("recv req: no rsp to retransmit")
		return nil
	}

	rx.log.Debugf("recv req: retransmit rsp")
	if err := rx.source.writeResponse(rx.server.conn, rx.msgBuf, rx.raddr); err != nil {
		return errors.Wrapf(err, "rxtr[%s] retransmit", rx.id)
	}
	return nil
}

func (rx *RxTransaction) handleTimeout() {
	rx.log.Debugf("timeout, delete rxtr")
	delete(rx.server.rxTrans, rx.id)
}

func (rx *RxTransaction) startTimer() *time.Timer {
	rx.log.Debugf("start timer(%s)", rx.timeout)
	t := time.AfterFunc(
		rx.timeout,
		func() {
			rx.server.NotifyTransTimeout(RX, rx.id)
		},
	)
	return t
}
